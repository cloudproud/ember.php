<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Otlp;

/**
 * detect::scrub (docs/contract.md, "Secrets inside a value"): a URL's credentials, `password=…` in a query or a
 * connection string, a JSON document in a string. It reads structure, never what a secret looks like.
 *
 * @internal
 */
final class Scrub
{
    private const SPACE = " \t\n\f\r";
    private const NAME = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.[]%$';

    /** $text, valid UTF-8, with the secrets it names replaced; the same bytes when it names none. */
    public static function text(#[\SensitiveParameter] string $text): string
    {
        if (!self::mayHold($text)) {
            return $text;
        }
        if (preg_match('/^[' . Redaction::SPACE . ']*[{[]/u', $text) && self::document($text)) {
            static $default = new Redaction();
            return (new JsonRedaction($default, true, $text))->run('', Redaction::NONE);
        }
        return self::pairs(self::userinfo($text));
    }

    /** Whether {@see self::text()} could change $text, JSON escapes included: a cheap test before decoding. */
    public static function mayHold(#[\SensitiveParameter] string $text): bool
    {
        return strcspn($text, '=%@{[\\') < strlen($text);
    }

    /** JSON, or a document cut at its end. $text starts with whitespace, `{` or `[`. */
    private static function document(#[\SensitiveParameter] string $text): bool
    {
        $n = strlen($text);
        $open = '';
        $expected = 'value';
        for ($at = 0; ($at += strspn($text, " \t\r\n", $at)) < $n;) {
            $c = $text[$at];
            if ($expected === 'end') {
                return false;
            }
            if ($expected === 'next') {
                $object = $open[-1] === '{';
                if ($c === ',') {
                    $expected = $object ? 'key' : 'value';
                } elseif ($c === ($object ? '}' : ']')) {
                    $open = substr($open, 0, -1);
                    $expected = $open === '' ? 'end' : 'next';
                } else {
                    return false;
                }
                ++$at;
                continue;
            }
            if ($expected === 'colon') {
                if ($c !== ':') {
                    return false;
                }
                ++$at;
                $expected = 'value';
                continue;
            }
            if (($expected === 'first key' && $c === '}') || ($expected === 'first value' && $c === ']')) {
                $expected = 'next';
                continue;
            }
            $key = $expected === 'key' || $expected === 'first key';
            if ($c === '"') {
                for (++$at; ; $at += $text[$at + 1] === 'u' ? 6 : 2) {
                    $at += strcspn($text, "\"\\\0\1\2\3\4\5\6\7\x08\t\n\x0b\f\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f", $at);
                    if ($at >= $n || ($text[$at] === '\\' && $at + 1 === $n)) {
                        return true;
                    }
                    if ($text[$at] !== '\\') {
                        break;
                    }
                    if ($text[$at + 1] === 'u') {
                        if ($at + 6 > $n) {
                            return true;
                        }
                        if (!ctype_xdigit(substr($text, $at + 2, 4))) {
                            return false;
                        }
                    } elseif (!str_contains('"\\/bfnrt', $text[$at + 1])) {
                        return false;
                    }
                }
                if ($text[$at] !== '"') {
                    return false;
                }
                ++$at;
                $expected = $key ? 'colon' : 'next';
            } elseif ($key) {
                return false;
            } elseif ($c === '{' || $c === '[') {
                $open .= $c;
                ++$at;
                $expected = $c === '{' ? 'first key' : 'first value';
            } elseif (preg_match('/\G(?:-|-?(?:0|[1-9][0-9]*+)(?:\.|(?:\.[0-9]++)?[eE][+-]?)|t(?:ru?)?|f(?:a(?:ls?)?)?|n(?:ul?)?)$/D', $text, $m, 0, $at)) {
                return true;
            } elseif (preg_match('/\G(?:-?(?:0(?![0-9])|[1-9][0-9]*+)(?:\.[0-9]++)?(?:[eE][+-]?[0-9]++)?|true|false|null)/', $text, $m, 0, $at)) {
                $at += strlen($m[0]);
                $expected = 'next';
            } else {
                return false;
            }
        }
        return true;
    }

    /** The password of every `SCHEME://USER:PASSWORD@HOST`, and of HTTP a user without one: it is a token. */
    private static function userinfo(#[\SensitiveParameter] string $text): string
    {
        if (!str_contains($text, '://')) {
            return $text;
        }
        return preg_replace_callback('~(https?)?://([^' . Redaction::SPACE . '/?#"\'<>]*+)~u', static function (array $m): string {
            $at = strrpos($m[2], '@');
            if ($at === false) {
                return $m[0];
            }
            $colon = strpos(substr($m[2], 0, $at), ':');
            if ($colon === false && $m[1] === '') {
                return $m[0];
            }
            $secret = $colon === false ? 0 : $colon + 1;
            return $secret === $at ? $m[0]
                : $m[1] . '://' . substr($m[2], 0, $secret) . Redaction::REDACTED . substr($m[2], $at);
        }, $text) ?? Redaction::REDACTED;
    }

    /**
     * The value of every `NAME=VALUE` with a secret name, `=` also as `%3D`. A value ends at `&`, `;`, whitespace, a
     * quote or a comma before whitespace; a quoted one at its quote.
     */
    private static function pairs(#[\SensitiveParameter] string $text): string
    {
        $n = strlen($text);
        $out = '';
        for ($at = $floor = $copied = 0; ($at += strcspn($text, '=%', $at)) < $n;) {
            $encoded = $text[$at] === '%';
            if ($encoded && strcasecmp(substr($text, $at + 1, 2), '3d') !== 0) {
                ++$at;
                continue;
            }
            $before = substr($text, $floor, $at - $floor);
            $name = $encoded ? $before : rtrim($before, ' ');
            $spaces = strlen($before) > strlen($name);
            $name = substr($name, strlen($name) - strspn(strrev($name), self::NAME));
            $at += $encoded ? 3 : strspn($text, '=', $at);
            $floor = $at;
            $name = HttpText::lossy(urldecode($name));
            if (!Otlp::secret(preg_replace('~^.*[?&;/:# ]~s', '', $name))) {
                continue;
            }
            if ($spaces) {
                $at += strspn($text, ' ', $at);
            }
            $at += strspn($text, '\\', $at);
            $quote = $text[$at] ?? '';
            if ($quote === '"' || $quote === "'") {
                $value = ++$at;
                while (($at += strcspn($text, $quote . '\\', $at)) < $n && $text[$at] === '\\') {
                    $at += 2;
                }
            } else {
                $value = $at;
                while (($at += strcspn($text, '&;"\'<>,%' . self::SPACE, $at)) < $n) {
                    if ($text[$at] === ',' ? $at + 1 === $n || str_contains(self::SPACE, $text[$at + 1])
                        : $text[$at] !== '%' || ($encoded && in_array(strtolower(substr($text, $at + 1, 2)), ['26', '3b'], true))) {
                        break;
                    }
                    ++$at;
                }
            }
            // A backslash before the end, or before a multi-byte character, steps past a boundary.
            for ($at = min($at, $n); $at < $n && (ord($text[$at]) & 0xc0) === 0x80; ++$at);
            $floor = $at;
            if ($value < $at) {
                $out .= substr($text, $copied, $value - $copied) . Redaction::REDACTED;
                $copied = $at;
            }
        }
        return $out . substr($text, $copied);
    }
}
