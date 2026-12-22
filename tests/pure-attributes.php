<?php
// proto/vectors/attributes.json: the worker redacts span attributes and INTERNAL names as detect::otlp::redact does.
declare(strict_types=1);

use Ember\Protobuf as Pb;
use Ember\Pure\Hashes;
use Ember\Pure\Traces;

require __DIR__ . '/support.php';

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

/** A RedactedAttribute's fields as canonical protojson. */
function redactedAttribute(string $bytes): array
{
    $types = [1 => 'STRING', 2 => 'NUMBER', 3 => 'BOOL', 4 => 'NULL', 5 => 'OBJECT', 6 => 'ARRAY'];
    $signed = static fn (int $n): int => ($n >> 1) ^ -($n & 1);
    $out = [];
    foreach (fields($bytes) as $field => $values) {
        check(count($values) === 1, "Repeated field $field");
        [$name, $value] = match ($field) {
            1 => ['key', $values[0]],
            2 => ['value', $values[0]],
            3 => ['hash', $values[0]],
            4 => ['valueType', 'VALUE_TYPE_' . $types[$values[0]]],
            5 => ['sensitive', $values[0] === 1],
            6 => ['length', (string) $values[0]],
            7 => ['shape', $values[0]],
            8 => ['number', array_filter([
                'index' => $signed(fields($values[0])[2][0] ?? 0),
                'integer' => (bool) (fields($values[0])[3][0] ?? 0),
                'sign' => $signed(fields($values[0])[1][0] ?? 0),
            ])],
        };
        $out[$name] = $value;
    }
    ksort($out);
    return $out;
}

$traces = new Traces(new Hashes(str_repeat("\x07", 32)));
$redact = static function (int $kind, string $name, string $attributes = '') use ($traces): array {
    $span = Pb::bytes(1, str_repeat("\x01", 16)) . Pb::bytes(2, str_repeat("\x02", 8)) . Pb::str(5, $name)
        . Pb::uint(6, $kind) . $attributes;
    foreach ($traces->split(Pb::bytes(1, Pb::bytes(2, Pb::bytes(2, $span))), '') as [$redacted]) {
        return fields($redacted);
    }
};
$vectors = json_decode(file_get_contents($argv[1] . '/vectors/attributes.json'), true, flags: JSON_THROW_ON_ERROR);
foreach ($vectors['attributes'] as $case) {
    $value = $case['value'] === null ? '' : Pb::bytes(2, anyValue($case['value']));
    $got = redactedAttribute($redact($case['kind'], 'x', Pb::bytes(9, Pb::str(1, $case['key']) . $value))[15][0]);
    ksort($case['redacted']);
    check($got === $case['redacted'], $case['name'] . ': ' . json_encode($got));
}
foreach ($vectors['names'] as $case) {
    check(($redact(1, $case['name'])[25][0] ?? null) === $case['readable'], 'INTERNAL name ' . $case['name']);
    check(!isset($redact(3, $case['name'])[25]), 'Only an INTERNAL name is readable');
}
echo 'Verified ', count($vectors['attributes']), ' attribute and ', count($vectors['names']), ' name vectors on PHP ',
    PHP_VERSION, "\n";
