<?php
// Every HTTP case of the operation standard as a real request to PHP's own web server, judged by the standard's checker
// (proto/conformance/operations.py, needs Python 3). PHP 7.4 and later, without Composer.
declare(strict_types=1);

require __DIR__ . '/support.php';

/** An encoded Event as protojson, as far as the standard reads it. */
function protojson(string $bytes): array
{
    $keyed = static function (array $messages): array {
        return array_map(static function (array $pair): array {
            return ['key' => $pair[0], 'value' => $pair[1]];
        }, pairs($messages));
    };
    $event = fields($bytes);
    $encodings = ['ENCODING_UNSPECIFIED', 'ENCODING_PAIRS', 'ENCODING_JSON', 'ENCODING_FORM', 'ENCODING_MULTIPART'];
    $parts = array_map(static function (string $bytes) use ($keyed, $encodings): array {
        $part = fields($bytes);
        return ['name' => $part[1][0], 'sourceWide' => ($part[2][0] ?? 0) === 1, 'encoding' => $encodings[$part[3][0] ?? 0],
            'pairs' => $keyed($part[4] ?? []), 'origin' => ($part[8][0] ?? 0) === 1 ? 'ORIGIN_SERVICE' : 'ORIGIN_CLIENT'];
    }, $event[9]);
    return ['id' => $event[1][0], 'ts' => (string) $event[2][0], 'source' => $event[6][0], 'operationText' => $event[7][0] ?? '',
        'operation' => $keyed($event[19]), 'unmatched' => ($event[8][0] ?? 0) === 1, 'parts' => $parts,
        'fingerprint' => $keyed($event[21] ?? []),
        'clientAddress' => $event[10][0] ?? '', 'request' => $event[12][0]];
}

$agent = new Agent();
$server = new Server($agent, [], true);
// PHP before 8.4 names the requested path as the script here; a rewrite rule names the front controller.
$load = '<?php $_SERVER["SCRIPT_NAME"] = "/index.php"; require ' . var_export(dirname(__DIR__) . '/bootstrap.php', true) . '; ';
$results = [];
foreach (json_decode(file_get_contents(__DIR__ . '/../data/runtime/proto/vectors/operations.json'), true)['cases'] as $case) {
    // A front controller, as a framework's router runs it: `/index.php` serves every path.
    $route = $case['route'] === null ? '' : preg_replace('/^\w+ /', '', $case['route']);
    $ends = $case['ends'] ?? '';
    if ($ends === 'aborted_before_response' || $ends === 'aborted_after_headers') {
        // PHP learns that a client left only from output, so the request ends as any other: the event has its status.
        $case['response'] = $case['status'];
    }
    $code = $case['route'] === null && $case['response'] === 200 ? '' // a fallback that no router chose
        : 'ember_set_route(' . var_export($route, true) . ');';
    $code .= $ends === 'handler_failed' ? 'throw new Exception("synthetic");' : 'http_response_code(' . $case['response'] . ');';
    file_put_contents($server->root . '/index.php', $load . $code);
    ['method' => $method, 'target' => $target] = $case['request'];
    $status = $server->send("$method $target HTTP/1.0\r\nHost: shop.test\r\nAuthorization: Bearer synthetic\r\n\r\n");
    check($status === (string) $case['status'], "{$case['name']}: answered $status");
    $events = $agent->capture()['events'];
    check(count($events) === 1, "{$case['name']}: " . count($events) . ' events');
    $results[$case['name']] = protojson($events[0]);
}

// Without a router a 405 is the script's own answer.
file_put_contents($server->root . '/index.php', $load . 'http_response_code(405);');
$server->send("PUT /index.php HTTP/1.0\r\nHost: shop.test\r\n\r\n");
$event = protojson($agent->capture()['events'][0]);
check(!$event['unmatched'] && $event['operation'][1]['value'] === '/index.php', 'A 405 without a router');
// The template stays the operation of a method it does not allow.
$event = $results['a method the route does not allow'];
check($event['unmatched'] && $event['operation'][1]['value'] === '/orders/{id}', 'A 405 of a declared route');

$file = tempnam(sys_get_temp_dir(), 'ember-operations-');
file_put_contents($file, json_encode($results, JSON_THROW_ON_ERROR));
exec('python3 ' . escapeshellarg(__DIR__ . '/../data/runtime/proto/conformance/operations.py') . ' cases ' . escapeshellarg($file) . ' 2>&1', $report, $exit);
unlink($file);
check($exit === 0, implode("\n", $report));
echo 'PHP ', PHP_VERSION, ': ', end($report), "\n";
