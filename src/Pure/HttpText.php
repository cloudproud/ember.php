<?php
declare(strict_types=1);

namespace Ember\Pure;

use Ember\Protobuf as Pb;
use UnexpectedValueException;

/**
 * Text primitives from detect::text and detect::extract. ASCII classes must not depend on the service's locale.
 *
 * @internal
 */
final class HttpText
{
    private const LOWER = 'abcdefghijklmnopqrstuvwxyz';
    private const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    private const DIGITS = '0123456789';
    private const PUNCT = '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~';

    /** detect::extract::key_name: a placeholder, or the name without control characters, of which no database stores the zero byte. */
    public static function name(string $s): string
    {
        return self::placeholder($s) ?? self::printable($s);
    }

    public static function printable(string $s): string
    {
        return preg_replace('/\p{Cc}/u', "\u{fffd}", $s) ?? throw new UnexpectedValueException('Invalid HTTP name');
    }

    /** What stands for a name that is an identifier. */
    public static function placeholder(string $s): ?string
    {
        $n = strlen($s);
        if ($n !== 0 && strspn($s, self::DIGITS) === $n) {
            return '{num}';
        }
        if ($n === 36 && preg_match('/^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$/D', $s)) {
            return '{uuid}';
        }
        if ($n >= 16 && strspn($s, self::DIGITS . 'abcdefABCDEF') === $n) {
            return '{hex}';
        }
        if ($n >= 20 && strspn($s, self::LOWER . self::UPPER . self::DIGITS . '-_') === $n
            && strcspn($s, self::DIGITS) < $n && strcspn($s, self::LOWER . self::UPPER) < $n) {
            return '{token}';
        }
        return null;
    }

    /** Unlike the SDK's header mapping, from_utf8_lossy replaces a broken multi-byte prefix as one unit. */
    public static function lossy(string $bytes): string
    {
        if (preg_match('//u', $bytes)) {
            return $bytes;
        }
        $three = '(?:\xe0[\xa0-\xbf]|[\xe1-\xec\xee-\xef][\x80-\xbf]|\xed[\x80-\x9f])';
        $four = '(?:\xf0[\x90-\xbf]|[\xf1-\xf3][\x80-\xbf]|\xf4[\x80-\x8f])';
        $valid = '(?:[\xc2-\xdf]|' . $three . '|' . $four . '[\x80-\xbf])[\x80-\xbf]';
        $invalid = $four . '[\x80-\xbf]?|' . $three . '|[\x80-\xff]';
        return preg_replace('/' . $valid . '(*SKIP)(*F)|' . $invalid . '/', "\u{fffd}", $bytes)
            ?? throw new UnexpectedValueException('Invalid HTTP body text');
    }

    public static function classes(string $text): int
    {
        $mask = 0;
        foreach (count_chars($text, 1) as $code => $_) {
            $mask |= 1 << match (true) {
                $code >= 97 && $code <= 122 => 0,
                $code >= 65 && $code <= 90 => 1,
                $code >= 48 && $code <= 57 => 2,
                $code === 32 => 3,
                $code === 9 || $code === 10 || $code === 13 => 4,
                $code < 32 || $code === 127 => 5,
                $code > 127 => 6,
                default => 7 + strpos(self::PUNCT, chr($code)),
            };
        }
        return $mask;
    }

    public static function shape(string $text): string
    {
        $shape = '';
        for ($offset = 0, $n = strlen($text); $offset < $n; $offset += $len) {
            if (strlen($shape) === 24) {
                return $shape . '…';
            }
            if (!preg_match('/\G(?:[0-9a-zA-Z]++|[^\x00-\x7f]++|[ \t\r\n\f]++|.)/s', $text, $m, 0, $offset)) {
                throw new UnexpectedValueException('Invalid HTTP field text');
            }
            $word = $m[0];
            $len = strlen($word);
            $code = ord($word[0]);
            $shape .= match (true) {
                $code > 127 => 'u',
                str_contains(" \t\r\n\f", $word[0]) => ' ',
                $code < 32 || $code === 127 => '^',
                str_contains(self::PUNCT, $word[0]) => $word[0],
                strspn($word, self::DIGITS) === $len => '9',
                strspn($word, self::LOWER) === $len => 'a',
                strspn($word, self::UPPER) === $len => 'A',
                str_contains(self::UPPER, $word[0]) && strspn($word, self::LOWER, 1) === $len - 1 => 'C',
                default => 'w',
            };
        }
        return $shape;
    }

    /** Numeric readings of strings exclude identifiers, exponents, whitespace and more than 15 digits. */
    public static function decimal(string $text): ?float
    {
        return strlen($text) <= 17 && preg_match('/^-?(0|[1-9][0-9]*)(?:\.([0-9]+))?$/D', $text, $m)
            && strlen($m[1]) + strlen($m[2] ?? '') <= 15 ? (float) $text : null;
    }

    /** The encoded NumberBucket of detect::sketch::bucket; null for NaN and infinities. */
    public static function bucket(float $x): ?string
    {
        if (!is_finite($x)) {
            return null;
        }
        $sign = abs($x) < 1e-9 ? 0 : ($x <=> 0);
        $index = $sign ? (int) ceil(log(abs($x)) / log(1.02)) : 0;
        return Pb::uint(1, ($sign << 1) ^ ($sign >> 31)) . Pb::uint(2, ($index << 1) ^ ($index >> 31))
            . Pb::uint(3, (int) ($x === floor($x)));
    }

    /** Rust's f64 Display uses shortest round-tripping digits, always in decimal notation. */
    public static function number(float $x): string
    {
        if (abs($x) < 1e15 && $x === floor($x)) {
            return (string) (int) $x;
        }
        $abs = abs($x);
        if (ini_get('serialize_precision') === '-1') {
            $s = json_encode($abs, JSON_THROW_ON_ERROR);
        } else {
            // Do not change the service's precision or locale.
            for ($digits = 1; $digits <= 17; ++$digits) {
                $s = sprintf('%.*h', $digits, $abs);
                if ((float) $s === $abs) {
                    break;
                }
            }
        }
        $sign = $x < 0 ? '-' : '';
        if (!str_contains($s, 'e')) {
            return $sign . $s;
        }
        [$mantissa, $exponent] = explode('e', $s);
        $digits = rtrim(str_replace('.', '', $mantissa), '0');
        $point = 1 + (int) $exponent;
        return $sign . match (true) {
            $point <= 0 => '0.' . str_repeat('0', -$point) . $digits,
            $point >= strlen($digits) => str_pad($digits, $point, '0'),
            default => substr($digits, 0, $point) . '.' . substr($digits, $point),
        };
    }
}
