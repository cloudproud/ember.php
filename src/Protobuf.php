<?php

namespace Ember;

/**
 * Hand-encoded protobuf: the few wire types `Submission`, `Event` and OTLP need. Field numbers follow
 * proto/ember/v1 and the vendored OTLP protos.
 *
 * @internal
 */
final class Protobuf
{
    public static function varint(int $v): string
    {
        $out = '';
        // logical shift, so a negative int64 is its ten-byte two's complement
        while ($v < 0 || $v > 0x7f) {
            $out .= \chr(($v & 0x7f) | 0x80);
            $v = ($v >> 7) & 0x01ffffffffffffff;
        }
        return $out . \chr($v);
    }

    /** A varint field, omitted when zero (proto3 default). */
    public static function uint(int $field, int $v): string
    {
        return $v !== 0 ? self::varint($field << 3) . self::varint($v) : '';
    }

    /** A length-delimited field, written even when empty. */
    public static function bytes(int $field, string $v): string
    {
        return self::varint($field << 3 | 2) . self::varint(\strlen($v)) . $v;
    }

    /** A string field, omitted when empty; invalid UTF-8 replaced. */
    public static function str(int $field, string $v): string
    {
        return $v === '' ? '' : self::bytes($field, self::utf8($v));
    }

    /** A KeyValue. */
    public static function pair(int $field, string $key, string $value): string
    {
        return self::bytes($field, self::str(1, $key) . self::str(2, $value));
    }

    public static function fixed64(int $field, int $v): string
    {
        return $v !== 0 ? self::varint($field << 3 | 1) . \pack('P', $v) : '';
    }

    public static function fixed32(int $field, int $v): string
    {
        return $v !== 0 ? self::varint($field << 3 | 5) . \pack('V', $v) : '';
    }

    public static function double(int $field, float $v): string
    {
        return self::varint($field << 3 | 1) . \pack('e', $v);
    }

    /** Each byte that is not part of valid UTF-8 becomes U+FFFD (as Go's validUTF8). */
    public static function utf8(string $s): string
    {
        if (\preg_match('//u', $s)) {
            return $s;
        }
        $out = '';
        $n = \strlen($s);
        for ($i = 0; $i < $n;) {
            $k = self::sequence($s, $i, $n);
            if ($k) {
                $out .= \substr($s, $i, $k);
                $i += $k;
            } else {
                $out .= "\u{FFFD}";
                $i++;
            }
        }
        return $out;
    }

    /** The length of the valid UTF-8 sequence at $i, or 0. */
    private static function sequence(string $s, int $i, int $n): int
    {
        $c = \ord($s[$i]);
        $lo = 0x80;
        $hi = 0xbf;
        if ($c < 0x80) {
            return 1;
        } elseif ($c >= 0xc2 && $c <= 0xdf) {
            $len = 2;
        } elseif ($c >= 0xe0 && $c <= 0xef) {
            $len = 3;
            $lo = $c === 0xe0 ? 0xa0 : 0x80;
            $hi = $c === 0xed ? 0x9f : 0xbf;
        } elseif ($c >= 0xf0 && $c <= 0xf4) {
            $len = 4;
            $lo = $c === 0xf0 ? 0x90 : 0x80;
            $hi = $c === 0xf4 ? 0x8f : 0xbf;
        } else {
            return 0;
        }
        if ($n - $i < $len) {
            return 0;
        }
        $c1 = \ord($s[$i + 1]);
        if ($c1 < $lo || $c1 > $hi) {
            return 0;
        }
        for ($j = 2; $j < $len; $j++) {
            $c = \ord($s[$i + $j]);
            if ($c < 0x80 || $c > 0xbf) {
                return 0;
            }
        }
        return $len;
    }
}
