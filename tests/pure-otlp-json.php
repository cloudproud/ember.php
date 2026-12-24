<?php
// OTLP/HTTP JSON as the vectors write it, encoded.
declare(strict_types=1);

use Ember\Protobuf as Pb;

/** An OTLP/HTTP JSON AnyValue, encoded. */
function anyValue(array $json): string
{
    $value = reset($json);
    $list = static fn (int $field, array $items): string => Pb::bytes($field, implode('', array_map(
        static fn (string $item): string => Pb::bytes(1, $item), $items)));
    return match (key($json)) {
        'stringValue' => Pb::bytes(1, $value),
        'boolValue' => "\x10" . chr((int) $value),
        'intValue' => "\x18" . Pb::varint((int) $value),
        'doubleValue' => Pb::double(4, match ($value) { 'NaN' => NAN, '-Infinity' => -INF, default => (float) $value }),
        'arrayValue' => $list(5, array_map('anyValue', $value['values'])),
        'kvlistValue' => $list(6, array_map(
            static fn (array $kv): string => Pb::bytes(1, $kv['key']) . Pb::bytes(2, anyValue($kv['value'])), $value['values'])),
        'bytesValue' => Pb::bytes(7, base64_decode($value, true)),
    };
}

/** What redaction reads of a ResourceSpans, encoded: its resource, scopes and spans. */
function resourceSpans(array $json): array
{
    $attributes = static fn (int $field, array $of): string => implode('', array_map(static fn (array $kv): string
        => Pb::bytes($field, Pb::str(1, $kv['key']) . Pb::bytes(2, anyValue($kv['value']))), $of['attributes'] ?? []));
    $out = ['resource' => [$attributes(1, $json['resource'] ?? [])], 'scope' => [], 'span' => []];
    foreach ($json['scopeSpans'] as $scope) {
        $out['scope'][] = $attributes(3, $scope['scope'] ?? []);
        foreach ($scope['spans'] as $span) {
            $bytes = Pb::uint(6, $span['kind'] ?? 0) . $attributes(9, $span);
            foreach ($span['events'] ?? [] as $event) {
                $bytes .= Pb::bytes(11, Pb::str(2, $event['name'] ?? '') . $attributes(3, $event));
            }
            foreach ($span['links'] ?? [] as $link) {
                $bytes .= Pb::bytes(13, $attributes(4, $link));
            }
            $out['span'][] = $bytes . (isset($span['status']) ? Pb::bytes(15, Pb::str(2, $span['status']['message'] ?? '')) : '');
        }
    }
    return $out;
}
