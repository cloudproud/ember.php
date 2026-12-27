<?php
// proto/vectors/php-http.json through the SDK under PHP's own web server, then through the pure producer.
// Its parser refuses lowercase methods and chunked bodies, and it listens on IPv4 only.
declare(strict_types=1);

use Ember\Protobuf as Pb;
use Ember\Pure\Hashes;
use Ember\Pure\HttpScope;
use Ember\Pure\Producer;
use Ember\Pure\Redaction;
use Ember\Pure\Wire;

require __DIR__ . '/support.php';
if (isset($argv[2])) {
    require $argv[2];
}

const UNSUPPORTED = [
    'matched route: keep the wire method and decoded path; a missing resource is not a router miss',
    'chunked body without Content-Length: the size is the body\'s',
    'IPv6 peer; an IPv4-mapped hop becomes IPv4',
    'the method is uppercased',
];
const ENCODINGS = ['ENCODING_UNSPECIFIED', 'ENCODING_PAIRS', 'ENCODING_JSON', 'ENCODING_FORM', 'ENCODING_MULTIPART'];

/** An encoded Event as the vectors write it, defaults left out. */
function event(string $bytes): array
{
    $event = fields($bytes);
    $out = [];
    foreach ([1 => 'id', 3 => 'trace_id', 5 => 'trace_sampled', 6 => 'source', 8 => 'unmatched',
        10 => 'client_address', 11 => 'principal', 17 => 'actor', 20 => 'parent_span_id'] as $tag => $name) {
        if (isset($event[$tag])) {
            $out[$name] = $tag === 5 || $tag === 8 ? $event[$tag][0] === 1 : $event[$tag][0];
        }
    }
    $out['operation'] = pairs($event[19]);
    foreach ($event[9] as $bytes) {
        $part = fields($bytes);
        $out['parts'][] = array_filter([
            'name' => $part[1][0], 'source_wide' => ($part[2][0] ?? 0) === 1, 'encoding' => ENCODINGS[$part[3][0] ?? 0],
            'pairs' => pairs($part[4] ?? []),
            'data' => $part[5][0] ?? '', 'truncated' => ($part[6][0] ?? 0) === 1, 'size' => $part[7][0] ?? 0,
            'origin' => ($part[8][0] ?? 0) === 1 ? 'ORIGIN_SERVICE' : '',
        ], static fn($value) => $value && $value !== 'ENCODING_UNSPECIFIED');
    }
    return $out;
}

/** An event as SDKs before 0.9.0 queued it: its operation one text in field 7. */
function legacy(string $event, string $text): string
{
    $out = '';
    foreach (Wire::fields($event) as [$tag, $type, $value]) {
        $out .= ($tag === 8 ? Pb::str(7, $text) : '') . ($tag === 19 ? '' : ($type === 0 ? Pb::uint($tag, $value) : Pb::bytes($tag, $value)));
    }
    return str_contains($out, Pb::str(7, $text)) ? $out : $out . Pb::str(7, $text);
}

function expected(array $event): array
{
    unset($event['ts'], $event['request']);
    $pairs = static fn(array $pairs): array => array_map(static fn($pair) => [$pair['key'] ?? '', $pair['value'] ?? ''], $pairs);
    $event['operation'] = $pairs($event['operation']);
    foreach ($event['parts'] as &$part) {
        if (isset($part['pairs'])) {
            $part['pairs'] = $pairs($part['pairs']);
        }
        if (isset($part['data'])) {
            $part['data'] = base64_decode($part['data'], true);
        }
        if (isset($part['size'])) {
            $part['size'] = (int) $part['size'];
        }
    }
    return $event;
}

function sorted(array $value): array
{
    if (!array_is_list($value)) {
        ksort($value);
    }
    return array_map(static fn($item) => is_array($item) ? sorted($item) : $item, $value);
}

$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 3072]);
$producer = new Producer(Pb::str(1, '018e8a56-45dd-78e1-b18b-c3d41584c76c') . Pb::str(2, '018e8a56-45dd-78e1-b18b-c3d41584c76b')
    . Pb::bytes(3, random_bytes(32)) . Pb::str(4, openssl_pkey_get_details($key)['key']) . Pb::uint(5, 1),
    new Redaction('!*')); // keeps secret fields too, so the evidence is the event
$agent = new Agent();
$server = $ini = null;
$passed = $dropped = 0;
foreach (json_decode(file_get_contents($argv[1] . '/vectors/php-http.json'), true, flags: JSON_THROW_ON_ERROR)['vectors'] as $case) {
    $name = $case['name'];
    if (in_array($name, UNSUPPORTED, true)) {
        continue;
    }
    if ($server === null || $ini !== ($case['ini'] ?? [])) {
        $server = null;
        $ini = $case['ini'] ?? [];
        $server = new Server($agent, $ini);
    }
    foreach ($case['files'] as $path => $code) {
        is_dir(dirname($server->root . $path)) || mkdir(dirname($server->root . $path));
        file_put_contents($server->root . $path, $code);
    }
    $request = $case['request'];
    $body = str_repeat($request['body'] ?? '', $request['body_repeat'] ?? 1);
    $lines = array_map(static fn($header) => "$header[0]: $header[1]\r\n", $request['headers']);
    $head = mb_convert_encoding(implode('', $lines), 'ISO-8859-1', 'UTF-8'); // the vectors write bytes as Latin-1
    $server->send("{$request['method']} {$request['target']} HTTP/1.1\r\n{$head}Connection: close\r\n\r\n$body");
    $events = $agent->capture()['events'];
    check(count($events) === 1, "$name: one event");
    $got = event($events[0]);
    $want = expected($case['event']);
    // The client closes the connection here, not the server.
    foreach ($got['parts'] as &$part) {
        if ($part['name'] === 'header') {
            $part['pairs'] = array_values(array_filter($part['pairs'], static fn($pair) => $pair[0] !== 'connection'));
        }
    }
    unset($part);
    if (!isset($want['id'])) {
        check(preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D', $got['id']) === 1, "$name: id");
        unset($got['id']);
    }
    check(sorted($got) === sorted($want), "$name: got " . json_encode($got) . ', want ' . json_encode($want));

    $sealed = Wire::one($producer->seal(Pb::bytes(1, Pb::bytes(1, $events[0])), $dropped), [11 => 2]);
    $item = Wire::one($sealed[11], [2 => 2, 4 => 2]);
    $observation = fields($item[2]);
    check($dropped === 0 && strlen($item[4]) === strlen($events[0]) + 16, "$name: sealed evidence");
    check($observation[1][0] === 2 && pairs($observation[20]) === $want['operation'] && ($observation[7][0] ?? 0) === (int) ($want['unmatched'] ?? false)
        && $observation[15][0] === $want['parts'][4]['pairs'][0][1], "$name: observation");

    // The same request, queued by an SDK before 0.9.0.
    [[, $method], [, $route]] = $want['operation'];
    $old = Wire::one($producer->seal(Pb::bytes(1, Pb::bytes(1, legacy($events[0], "$method $route"))), $dropped), [11 => 2]);
    $old = Wire::one($old[11], [2 => 2, 4 => 2]);
    check($dropped === 0 && $old[2] === $item[2] && strlen($old[4]) === strlen($item[4]), "$name: queued by an older SDK");
    ++$passed;
}

// An older event without a path has the root route; one whose text names no operation is counted, not silently lost.
foreach (['GET ' => [0, '/'], 'GET /a b' => [0, '/a b'], 'GET' => [1, null], ' /a' => [1, null]] as $text => [$lost, $route]) {
    $sealed = $producer->seal(Pb::bytes(1, Pb::bytes(1, legacy($events[0], $text))), $dropped);
    check($dropped === $lost && ($sealed === '') === ($lost === 1), "'$text': $dropped dropped");
    if ($route !== null) {
        $observation = fields(Wire::one(Wire::one($sealed, [11 => 2])[11], [2 => 2])[2]);
        check(pairs($observation[20])[1] === ['route', $route] && !isset($observation[6]), "'$text': operation");
    }
}

// detect::operation::normalized: identifiers per value, counted in the text, and a cut that keeps the route.
foreach ([
    ['POST', '/api/users/42', ['POST', '/api/users/{num}'], 'operation.4'],
    ['POST', '/a/7/', ['POST', '/a/{num}/'], 'operation.3'],
    ['GET', '/a b c', ['GET', '/a b c'], null],
    ['GET', '/{unmatched}', ['GET', '/{unmatched}'], null],
    ['GET', "/\0.env\n", ['GET', "/\u{fffd}.env\u{fffd}"], null],
    ['POST', '/' . str_repeat('é/', 200), ['POST', '/' . str_repeat('é/', 125) . '…'], null],
    [str_repeat('M', 300), '/admin', [str_repeat('M', 32) . '…', '/admin'], null],
] as [$method, $route, $want, $field]) {
    $scope = new HttpScope(new Hashes(random_bytes(32)));
    $got = $scope->operation($method, $route);
    check($got === $want, json_encode($got, JSON_UNESCAPED_UNICODE));
    $keys = array_map(static fn(string $bytes): string => fields($bytes)[1][0], fields($scope->bytes())[1] ?? []);
    check($keys === ($field === null ? [] : [$field]), "$route: " . json_encode($keys));
}
echo "Verified $passed HTTP vectors on PHP ", PHP_VERSION, " through the SDK and the pure producer\n";
