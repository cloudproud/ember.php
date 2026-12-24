<?php
// proto/vectors/redact.json and the rules of detect::redact, then the settings through the queue and the worker.
declare(strict_types=1);

use Ember\Client;
use Ember\Config;
use Ember\Otlp;
use Ember\Protobuf as Pb;
use Ember\Pure\Redaction;
use Ember\Pure\Worker;
use Ember\Span;

require __DIR__ . '/support.php';
require __DIR__ . '/pure-otlp-json.php';
if (isset($argv[2])) {
    require $argv[2];
}

const ENCODINGS = ['ENCODING_UNSPECIFIED' => 0, 'ENCODING_PAIRS' => 1, 'ENCODING_JSON' => 2, 'ENCODING_FORM' => 3,
    'ENCODING_MULTIPART' => 4];

/** A protojson Event, encoded. */
function encoded(array $event): string
{
    $out = Pb::str(6, $event['source']);
    foreach ($event['operation'] as $pair) {
        $out .= Pb::pair(19, $pair['key'], $pair['value']);
    }
    foreach ($event['parts'] as $part) {
        $pairs = array_map(static fn(array $pair): string => Pb::pair(4, $pair['key'], $pair['value']),
            $part['pairs'] ?? []);
        $out .= Pb::bytes(9, Pb::str(1, $part['name']) . Pb::uint(2, (int) ($part['source_wide'] ?? false))
            . Pb::uint(3, ENCODINGS[$part['encoding']]) . implode('', $pairs)
            . (isset($part['data']) ? Pb::bytes(5, base64_decode($part['data'], true)) : '')
            . Pb::uint(6, (int) ($part['truncated'] ?? false)) . Pb::uint(7, (int) ($part['size'] ?? 0))
            . Pb::uint(8, (int) (($part['origin'] ?? '') === 'ORIGIN_SERVICE')));
    }
    return $out . Pb::str(10, $event['client_address'] ?? '') . Pb::str(11, $event['principal'] ?? '')
        . Pb::str(17, $event['actor'] ?? '');
}

/** An encoded Event's fields, without what holds its default. */
function decoded(string $event): array
{
    $fields = fields($event);
    $fields[9] = array_map(static function (string $part): array {
        $part = array_filter(fields($part), static fn(array $values): bool => $values !== ['']);
        ksort($part);
        return $part;
    }, $fields[9]);
    return $fields;
}

$count = 0;
foreach (json_decode(file_get_contents($argv[1] . '/vectors/redact.json'), true, flags: JSON_THROW_ON_ERROR) as $case) {
    if ($case['event']['source'] !== 'http') {
        continue; // This producer takes no statements.
    }
    $redaction = new Redaction($case['rules'] ?? '', $case['identity_key'] ?? '');
    $observed = $redaction->event(encoded($case['event']));
    if (isset($case['observed'])) {
        check(decoded($observed) === decoded(encoded($case['observed'])), $case['name'] . ': observed');
    }
    $sealed = $redaction->event($observed, true);
    check(decoded($sealed) === decoded(encoded($case['sealed'])), $case['name'] . ': sealed ' . $sealed);
    ++$count;
}
check($count >= 19, "Only $count redaction vectors");
foreach (json_decode(file_get_contents($argv[1] . '/vectors/redact-spans.json'), true, flags: JSON_THROW_ON_ERROR) as $case) {
    $redaction = new Redaction($case['rules'] ?? '', $case['identity_key'] ?? '');
    $observed = resourceSpans($case['observed'] ?? $case['spans']);
    $sealed = resourceSpans($case['sealed']);
    foreach (resourceSpans($case['spans']) as $kind => $items) {
        foreach ($items as $i => $item) {
            $item = $redaction->$kind($item);
            check($item === $observed[$kind][$i], "{$case['name']}: observed $kind $item");
            $item = $redaction->$kind($item, true);
            check($item === $sealed[$kind][$i], "{$case['name']}: sealed $kind $item");
        }
    }
    ++$count;
}

foreach ([
    ['query.q', 'query.q', true],
    ['query.q', 'query.qq', false],
    ['query.Q', 'QUERY.q', true],
    ['query.*', 'query.filter.name', true],
    ['query.*', 'query', false],
    ['body.**.email', 'body.email', true],
    ['body.**.email', 'body.users[].email', true],
    ['body.**.email', 'body.a.b.email', true],
    ['body.**.email', 'body.myemail', false],
    ['body.*email', 'body.myemail', true],
    ['body.items[].id', 'body.items[].id', true],
    ['**.id', 'body.id', true],
    ['a.**.b.**.c', 'a.x.b.y.z.c', true],
    ['a.**.b.**.c', 'a.x.y.c', false],
    ['a.**.b.**.b', 'a.b', false],
    ['*a*a', 'a', false],
    ['*ab*ab', 'xabyabzab', true],
    [str_repeat('*a', 100), str_repeat('a', 99), false],
] as [$rule, $path, $expected]) {
    $redaction = new Redaction($rule);
    check($redaction->redacts($redaction->judge($path, ''), false) === $expected, "$rule on $path");
}

$key = bin2hex(random_bytes(16));
foreach (['!', '!!a', str_repeat('a', 257), str_repeat('a ', 129), "\xff"] as $rules) {
    try {
        new Redaction($rules);
        throw new LogicException('Accepted invalid rules');
    } catch (InvalidArgumentException $e) {
    }
}
try {
    new Redaction('', 'short-secret');
    throw new LogicException('Accepted a short identity key');
} catch (InvalidArgumentException $e) {
    check(!str_contains((string) $e, 'short-secret'), 'An error quotes the key');
}
check(!str_contains(print_r(new Redaction('', $key), true), $key), 'Debug output holds the key');

// Whatever point the capture limit cuts at, no part of a secret stays.
$body = static fn(int $encoding, string $data): string => Pb::bytes(9, Pb::str(1, 'body') . Pb::uint(3, $encoding)
    . Pb::bytes(5, $data) . Pb::uint(7, strlen($data)));
$redacted = static fn(int $encoding, string $data): string =>
    fields(fields((new Redaction())->event($body($encoding, $data), true))[9][0])[5][0];
foreach ([2 => '{"a":"x","user":{"password":"hunter2\"zz","n":1},"tokens":["hunter3",4],"z":2}', 3 => 'a=x&password=hunter2&z=1',
    4 => "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n--b--\r\n"] as $encoding => $data) {
    for ($n = 0; $n <= strlen($data); ++$n) {
        $out = $redacted($encoding, substr($data, 0, $n));
        check(!str_contains($out, 'hunt') && !str_contains($out, 'zz'), "Cut at $n: $out");
    }
}
check($redacted(2, '{"a":1 "b":2}') === '{"a":1 "', 'Text after a JSON error');
check(!str_contains($redacted(2, str_repeat('[', 200) . '"hunter2"'), 'hunter2'), 'Text below the nesting limit');

// Attributes: structure stays, a rule can keep a secret, map values follow their names.
$map = Pb::bytes(9, Pb::str(1, 'app.map') . Pb::bytes(2, Pb::bytes(6, Pb::bytes(1, Pb::str(1, 'pwd') . Pb::bytes(2, Otlp::value('hunter3')))
    . Pb::bytes(1, Pb::str(1, 'name') . Pb::bytes(2, Otlp::value('ann'))))));
$span = Pb::uint(6, 2) . Otlp::attributes(9, ['http.route' => '/a/{id}', 'http.response.status_code' => 200,
    'url.full' => 'https://x/?code=1', 'client.address' => '192.0.2.1', 'enduser.id' => 42, 'app.token' => 'hunter2'])
    . $map . Pb::bytes(11, Otlp::attributes(3, ['exception.message' => 'for a@b.c'])) . Pb::bytes(15, Pb::str(2, 'for a@b.c'));
$attributes = static function (string $span): array {
    foreach (fields($span)[9] as $attribute) {
        $value = fields(fields($attribute)[2][0]);
        $out[fields($attribute)[1][0]] = $value[1][0] ?? $value[3][0] ?? $value[6][0];
    }
    return $out;
};
$redaction = new Redaction('span.*, !span.client.address, !span.enduser.id, !span.app.*, event.exception.message, span.status.message', $key);
$observed = $redaction->span($span);
$hidden = ['url.full' => '[redacted]', 'client.address' => hash_hmac('sha256', 'address:192.0.2.1', $key),
    'enduser.id' => hash_hmac('sha256', 'user:42', $key)];
check($attributes($observed) === array_merge($attributes($span), $hidden), json_encode($attributes($observed)));
check(!str_contains($observed, 'a@b.c'), 'Event attributes and the status message follow the rules');
$sealed = $redaction->span($observed, true);
check($attributes($sealed)['app.token'] === 'hunter2' && str_contains($sealed, 'hunter3'), 'A rule keeps the token, in a map too');
check(!str_contains((new Redaction())->span($span, true), 'hunter3') && str_contains((new Redaction())->span($span, true), 'ann'),
    'Without a rule a map loses the values under secret names');
check($attributes((new Redaction())->span($span, true))['app.token'] === '[redacted]' && (new Redaction())->span($span) === $span,
    'Without a rule a secret attribute leaves the evidence only');

// The whole path: queue, worker, sealing, delivery.
$edge = new Edge();
$root = sys_get_temp_dir() . '/ember-redaction-' . bin2hex(random_bytes(8));
$queue = "$root/queue";
mkdir($root, 0700);
mkdir($queue, 0700);
$identity = "$root/identity";
file_put_contents($identity, " $key\n");
ini_set('error_log', "$root/log");
try {
    (new Worker($queue, $edge->keyFile, 'shop'))->prepare();
    $client = new Client(new Config(service: 'shop', phpQueue: $queue));
    $client->startScope();
    $client->setPrincipal('u-1');
    $client->tracer()->startSpan('charge', Span::KIND_INTERNAL, ['app.note' => 'shoes', 'app.token' => 'hunter2', 'app.n' => 'kept-3'])->end();
    $client->finishHttp(['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/a?q=shoes&limit=kept-1&session_id=hunter2',
        'CONTENT_TYPE' => 'application/json', 'HTTP_X_API_KEY' => 'hunter2', 'HTTP_X_FORWARDED_FOR' => '192.0.2.1',
        'REMOTE_ADDR' => '192.0.2.1', 'REQUEST_TIME_FLOAT' => microtime(true)],
        '{"user":{"email":"a@b.c","password":"hunter2"},"n":"kept-2"}', 200, 2);
    $rules = 'query.q body.**.email span.app.note';

    foreach ([['query.private, !', ''], [$rules, "$root/missing"], [$rules, 'relative'], [$rules, "$root/log"]] as [$redact, $file]) {
        file_put_contents("$root/log", '');
        $report = (new Worker($queue, $edge->keyFile, 'shop', redact: $redact, identityKeyFile: $file))->runOnce();
        check($report['reason'] === 'redaction' && !$report['accepted'] && !$report['dropped'], 'Invalid redaction must keep the queue');
        $lines = file("$root/log");
        check(count($lines) === 1 && preg_match('/redact setting|identity key file/', $lines[0]) === 1
            && !str_contains($lines[0], 'private'), 'Expected one log line that names the setting');
    }
    check($edge->evidence(1, 0.2) === [], 'Invalid redaction must send nothing');

    $report = (new Worker($queue, $edge->keyFile, 'shop', redact: $rules, identityKeyFile: $identity))->runOnce();
    check($report['reason'] === 'ok' && $report['accepted'] === 2, 'Delivery: ' . $report['reason']);
    $evidence = $edge->evidence(2);
    check(count($evidence) === 2, 'Expected an event and a span');
    $all = implode('', $evidence);
    foreach (['shoes', 'hunter2', 'a@b.c', '192.0.2.1', 'u-1', $key] as $value) {
        check(!str_contains($all, $value), "$value left the producer");
    }
    foreach (['kept-1', 'kept-2', 'kept-3', hash_hmac('sha256', 'user:u-1', $key), hash_hmac('sha256', 'address:192.0.2.1', $key)] as $value) {
        check(str_contains($all, $value), "$value is missing");
    }

    foreach (redactionCases() as $name => $case) {
        sendRedactionCase(new Client(new Config(service: 'shop', phpQueue: $queue)), $case);
        $report = (new Worker($queue, $edge->keyFile, 'shop', redact: $case[0]))->runOnce();
        check($report['reason'] === 'ok' && $report['accepted'] === 2, "$name: " . $report['reason']);
        checkRedactionCase($name, $case, $edge->evidence(2));
    }
} finally {
    array_map('unlink', array_merge(glob("$queue/*"), array_filter(glob("$root/*"), 'is_file')));
    rmdir($queue);
    rmdir($root);
}
echo "Verified $count redaction vectors on PHP ", PHP_VERSION, ", rules, cut bodies, attributes and the worker's evidence\n";
