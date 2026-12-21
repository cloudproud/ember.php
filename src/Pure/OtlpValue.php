<?php

declare(strict_types=1);

namespace Ember\Pure;

use UnexpectedValueException;

/** OTLP KeyValue and AnyValue. Non-string attributes are keyed over the Rust producer's compact protojson.
 * @internal
 */
final class OtlpValue
{
    /** @return array{string, ?array, int} key, AnyValue indexed by oneof tag (null if absent), key_strindex */
    public static function attribute(string $bytes, int $depth = 0): array
    {
        $kv = Wire::one($bytes, [1 => 2, 2 => 2, 3 => 0]);
        $key = $kv[1] ?? '';
        if (!\preg_match('//u', $key)) {
            throw new UnexpectedValueException('Invalid OTLP attribute key');
        }
        return [$key, isset($kv[2]) ? self::value($kv[2], $depth) : null, $kv[3] ?? 0];
    }

    public static function text(?array $value): string
    {
        return $value === null ? '' : ($value[1] ?? self::json($value));
    }

    private static function value(string $bytes, int $depth): array
    {
        $value = Wire::one($bytes, [1 => 2, 2 => 0, 3 => 0, 4 => 1, 5 => 2, 6 => 2, 7 => 2, 8 => 0]);
        if (\count($value) > 1 || (isset($value[1]) && !\preg_match('//u', $value[1]))) {
            throw new UnexpectedValueException('Invalid OTLP attribute value');
        }
        $tag = \array_key_first($value);
        if ($tag === 5 || $tag === 6) {
            if ($depth >= 32) {
                throw new UnexpectedValueException('OTLP value nested too deeply');
            }
            $items = '';
            foreach (Wire::fields($value[$tag]) as [$field, $wire, $item]) {
                if ($field !== 1) {
                    continue;
                }
                if ($wire !== 2) {
                    throw new UnexpectedValueException('Invalid OTLP list');
                }
                if ($items !== '') {
                    $items .= ',';
                }
                $items .= $tag === 5 ? self::json(self::value($item, $depth + 1)) : self::pair($item, $depth + 1);
            }
            $value[$tag] = $items === '' ? '{}' : '{"values":[' . $items . ']}';
        }
        return $value;
    }

    private static function json(array $value): string
    {
        return match (\array_key_first($value)) {
            null => '{}',
            1 => '{"stringValue":' . self::quote($value[1]) . '}',
            2 => $value[2] ? '{"boolValue":true}' : '{"boolValue":false}',
            3 => '{"intValue":"' . $value[3] . '"}',
            4 => '{"doubleValue":' . self::number($value[4]) . '}',
            5 => '{"arrayValue":' . $value[5] . '}',
            6 => '{"kvlistValue":' . $value[6] . '}',
            7 => '{"bytesValue":"' . \base64_encode($value[7]) . '"}',
            8 => '{"stringValueStrindex":' . (($value[8] << 32) >> 32) . '}',
        };
    }

    private static function pair(string $bytes, int $depth): string
    {
        [$key, $value, $index] = self::attribute($bytes, $depth);
        $fields = [];
        if ($key !== '') {
            $fields[] = '"key":' . self::quote($key);
        }
        if ($value !== null) {
            $fields[] = '"value":' . self::json($value);
        }
        $index = ($index << 32) >> 32;
        if ($index !== 0) {
            $fields[] = '"keyStrindex":' . $index;
        }
        return '{' . \implode(',', $fields) . '}';
    }

    private static function quote(string $text): string
    {
        return \json_encode($text, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_UNICODE | \JSON_UNESCAPED_SLASHES
            | \JSON_UNESCAPED_LINE_TERMINATORS);
    }

    /** serde_json writes finite doubles in shortest round-tripping form, fixed for exponents -5 through 15. */
    private static function number(int $bits): string
    {
        $n = \unpack('e', \pack('P', $bits))[1];
        if (!\is_finite($n)) {
            return 'null';
        }
        if ($n === 0.0) {
            return $bits === 0 ? '0.0' : '-0.0';
        }
        $abs = \abs($n);
        if (\ini_get('serialize_precision') === '-1') {
            $decimal = \json_encode($abs, \JSON_THROW_ON_ERROR | \JSON_PRESERVE_ZERO_FRACTION);
            if ($abs >= 1e-4 && $abs < 1e16) {
                return ($n < 0 ? '-' : '') . $decimal;
            }
        } else {
            // Do not change the service's ini settings to obtain round-trip precision.
            for ($precision = 1; $precision <= 17; ++$precision) {
                $decimal = \strtolower(\sprintf('%.*H', $precision, $abs));
                if ((float) $decimal === $abs) {
                    break;
                }
            }
        }
        $parts = \explode('e', $decimal);
        $flat = \str_replace('.', '', $parts[0]);
        $digits = \ltrim($flat, '0');
        $exp = (int) ($parts[1] ?? 0) + \strcspn($parts[0], '.') - 1 - (\strlen($flat) - \strlen($digits));
        $digits = \rtrim($digits, '0');
        $sign = $n < 0 ? '-' : '';
        if ($exp < -5 || $exp > 15) {
            $tail = \strlen($digits) > 1 ? '.' . \substr($digits, 1) : '';
            return $sign . $digits[0] . $tail . 'e' . ($exp > 0 ? '+' : '') . $exp;
        }
        if ($exp < 0) {
            return $sign . '0.' . \str_repeat('0', -1 - $exp) . $digits;
        }
        if (\strlen($digits) <= $exp + 1) {
            return $sign . \str_pad($digits, $exp + 1, '0') . '.0';
        }
        return $sign . \substr($digits, 0, $exp + 1) . '.' . \substr($digits, $exp + 1);
    }
}
