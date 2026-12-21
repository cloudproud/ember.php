<?php
// Called only by the parity mode of bench-php. Compare the signed payload's deterministic fields,
// and authenticate both ciphertexts and compare the actual protobuf evidence before discarding it.
declare(strict_types=1);

use Ember\Protobuf as Pb;
use Ember\Pure\Server;
use Ember\V1\Event;
use Ember\V1\SealedBatch;
use Opentelemetry\Proto\Collector\Trace\V1\ExportTraceServiceRequest;

function vectors(string $name): array
{
    $path = VECTORS . '/' . $name . '.json';
    return json_decode(file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);
}

function evidence(SealedBatch $batch, OpenSSLAsymmetricKey $key): array
{
    if (!openssl_private_decrypt($batch->getWrappedKey(), $dataKey, $key, OPENSSL_PKCS1_OAEP_PADDING, 'sha256')) {
        throw new RuntimeException('Cannot unwrap evidence');
    }
    $items = [];
    foreach ([$batch->getEvents(), $batch->getSpans()] as $group) {
        foreach ($group as $item) {
            $i = $item->getOrdinal();
            $n = pack('N', $i);
            $k = hash_hkdf('sha256', $dataKey, 32, 'ember/v1/seal/item' . $n);
            $bytes = $item->getSealed();
            $raw = openssl_decrypt(substr($bytes, 0, -16), 'aes-256-gcm', $k, OPENSSL_RAW_DATA,
                str_repeat("\0", 12), substr($bytes, -16), $batch->getNode() . $batch->getSealId() . $n);
            if ($raw === false || isset($items[$i])) {
                throw new RuntimeException('Invalid item or ordinal');
            }
            $items[$i] = $raw;
            $item->setSealed('');
        }
    }
    return $items;
}

function compareCapture(string $name, string $batch, int $count): void
{
    global $seal, $php, $key;
    $native = new SealedBatch();
    $native->mergeFromString($seal($batch));
    $candidate = new SealedBatch();
    $candidate->mergeFromString($php->seal($batch));
    $expected = evidence($native, $key);
    if (count($expected) !== $count || $candidate->getDropped() !== 0 || $expected !== evidence($candidate, $key)
        || visible($native) !== visible($candidate)) {
        throw new RuntimeException('Producer mismatch: ' . $name);
    }
}

function traceCapture(array $input, string $request, string $name): void
{
    $count = 0;
    foreach ($input['resourceSpans'] as $resource) {
        foreach ($resource['scopeSpans'] as $scope) {
            $count += count($scope['spans']);
        }
    }
    array_walk_recursive($input, static function (&$value, $key) {
        if (in_array($key, ['traceId', 'spanId', 'parentSpanId'], true)) {
            $value = base64_encode(hex2bin($value));
        }
    });
    $export = new ExportTraceServiceRequest();
    $export->mergeFromJsonString(json_encode($input, JSON_THROW_ON_ERROR));
    $trace = Pb::bytes(1, $export->serializeToString()) . Pb::str(2, $request) . Pb::bytes(3, Pb::uint(1, 123));
    compareCapture($name, Pb::bytes(1, Pb::bytes(2, $trace)), $count);
}

foreach (vectors('server-addresses')['normalize'] as $case) {
    if (Server::normalize($case['input']) !== $case['canonical']) {
        throw new RuntimeException('Server address mismatch');
    }
}
$httpVectors = vectors('php-http')['vectors'];
foreach ($httpVectors as $i => $case) {
    $event = new Event();
    $event->mergeFromJsonString(json_encode($case['event'], JSON_THROW_ON_ERROR));
    $event->setTs(1797811200125)->setRequest(sprintf('%032x', $i + 1));
    if (!$event->getId()) {
        $event->setId('sdk-generated');
    }
    compareCapture($case['name'], Pb::bytes(1, Pb::bytes(1, $event->serializeToString())), 1);
}
foreach (['{"pwd":{"nested":["private-login",false]},"items":[{"amount":-1.25},null],"name":"水"}',
    '{"number":0.0000001,"b":1e16,"nested":[1,2.4,3],"session":"private-cookie"}',
    '{"4":"one","11":"two","a":true,"word":"foo\\u0000bar"}', '{"bad":', "\xff"] as $json) {
    $event->getParts()[3]->setEncoding(2)->setData($json)->setSize(strlen($json))->setTruncated(false);
    compareCapture('JSON HTTP body', Pb::bytes(1, Pb::bytes(1, $event->serializeToString())), 1);
}
$event->getParts()[1]->setOrigin(1);
$invalid = 0;
if ($php->seal(Pb::bytes(1, Pb::bytes(1, $event->serializeToString())), $invalid) !== '' || $invalid !== 1) {
    throw new RuntimeException('Forged service origin accepted');
}
$traceVectors = vectors('trace')['vectors'];
foreach ($traceVectors as $case) {
    traceCapture($case['input'], $case['request'] ?? '', $case['name']);
}
$peers = vectors('peers')['vectors'];
$spans = [];
foreach ($peers as $i => $case) {
    $spans[] = ['traceId' => str_repeat('a', 32), 'spanId' => sprintf('%016x', $i + 1), 'kind' => $case['kind'],
        'attributes' => $case['attributes'], 'startTimeUnixNano' => '1797811200125000000', 'endTimeUnixNano' => '1797811200126000000'];
}
traceCapture(['resourceSpans' => [['scopeSpans' => [['spans' => $spans]]]]], '', 'OTLP peers');
printf("Verified Rust parity: %d PHP HTTP, %d trace and %d peer vectors, JSON, server addresses and forged origin\n",
    count($httpVectors), count($traceVectors), count($peers));
