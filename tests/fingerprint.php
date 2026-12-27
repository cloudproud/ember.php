<?php
// proto/vectors/fingerprint.json as requests to PHP's own web server, and how long a request took. PHP 7.4 and later.
declare(strict_types=1);

use Ember\Client;
use Ember\Config;

require __DIR__ . '/support.php';

/** The pairs of the one event of the last request, by key. */
$pairs = static function (Agent $agent): array {
    $events = $agent->capture()['events'];
    check(count($events) === 1, count($events) . ' events');
    $pairs = pairs(fields($events[0])[21] ?? []);
    usort($pairs, static function (array $a, array $b): int {
        return strcmp($a[0], $b[0]);
    });
    return $pairs;
};
$agent = new Agent();
$vectors = json_decode(file_get_contents(__DIR__ . '/../data/runtime/proto/vectors/fingerprint.json'), true)['vectors'];
foreach ($vectors as $case) {
    // The vectors' peer is 10.0.0.1, this one 127.0.0.1.
    $server = new Server($agent, [
        'ember.trusted_proxies' => str_replace('10.0.0.0/8', '127.0.0.1', implode(',', $case['trusted_proxies'] ?? [])),
        'ember.ja4_header' => $case['ja4_header'] ?? '']);
    $code = '';
    foreach ($case['set'] ?? [] as [$key, $value]) {
        $code .= 'ember_set_fingerprint(' . var_export($key, true) . ', ' . var_export($value, true) . ');';
    }
    file_put_contents($server->root . '/index.php', "<?php $code");
    $lines = array_map(static function (array $header): string {
        return "$header[0]: $header[1]\r\n";
    }, $case['headers']);
    $body = in_array(['Content-Length', '2'], $case['headers'], true) ? '{}' : '';
    $server->send("GET /index.php HTTP/1.0\r\n" . implode('', $lines) . "\r\n$body");
    $want = [];
    foreach ($case['fingerprint'] as $pair) {
        // The `header` part holds the agent, unless the service replaced it.
        if ($pair['key'] !== 'http.user_agent' || in_array([$pair['key'], $pair['value']], $case['set'] ?? [], true)) {
            $want[] = [$pair['key'], $pair['value']];
        }
    }
    $got = $pairs($agent);
    check($got === $want, "{$case['name']}: " . json_encode($got));
    unset($server);
}

// A worker's server may pass the headers in any order, so it names none. A request holds at most 32 pairs.
$client = new Client(new Config($agent->path));
$client->startScope();
for ($i = 0; $i < 40; ++$i) {
    ember_set_fingerprint("app.$i", 'first');
}
ember_set_fingerprint('app.0', 'last');
ember_set_fingerprint('app.1', str_repeat('x', 1025));
ember_set_fingerprint('app.2', "\xff");
$client->finishHttp(['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'HTTP_HOST' => 'shop.test'], '', 200, 2);
$got = $pairs($agent);
check(count($got) === 32 && $got[0] === ['app.0', 'last'] && $got[1] === ['app.1', 'first']
    && in_array(['app.2', "\u{FFFD}"], $got, true), json_encode($got));

// The duration runs from the request's start, before the SDK, to the end of the response, without the work after it.
$server = new Server($agent, [], true);
$load = '$_SERVER["SCRIPT_NAME"] = "/index.php"; usleep(60000); require ' . var_export(dirname(__DIR__) . '/bootstrap.php', true)
    . '; usleep(40000); ';
foreach (['at the end' => '', 'work after the response' => 'ob_end_flush(); sleep(1);',
    'finished by the script' => 'Ember\Client::current()->finish(); sleep(1);'] as $name => $code) {
    $server->run($load . $code);
    $duration = fields($agent->capture()['events'][0])[22][0] ?? 0;
    check($duration >= 99000 && $duration < 900000, "$name: $duration microseconds");
}
echo 'Verified ', count($vectors), ' fingerprint vectors and durations on PHP ', PHP_VERSION, "\n";
