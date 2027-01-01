<?php

declare(strict_types=1);

namespace Ember\Pure;

/** @internal Contract SipHash-2-4-128 and SipHash-1-3 (not sodium_crypto_shorthash). */
final class Hashes
{
    public readonly string $id;
    private array $valueState;
    private array $gramState;

    public function __serialize(): array
    {
        throw new \RuntimeException('Hash keys cannot be persisted');
    }

    public function __destruct()
    {
        foreach ($this->valueState as &$word) {
            $word = 0;
        }
        foreach ($this->gramState as &$word) {
            $word = 0;
        }
    }

    public function __debugInfo(): array
    {
        return ['id' => $this->id];
    }

    public function __construct(#[\SensitiveParameter] string $key)
    {
        $this->id = substr(hash('sha256', "ember/v1/key-id\0" . $key), 0, 16);
        $this->valueState = self::state(hash('sha256', "ember/v1/value\0" . $key, true));
        $this->valueState[1] ^= 0xee;
        $this->gramState = self::state(hash('sha256', "ember/v1/trigram\0" . $key, true));
    }

    private static function state(string $key): array
    {
        [, $x, $y] = unpack('P2', $key);
        return [0x736f6d6570736575 ^ $x, 0x646f72616e646f6d ^ $y,
            0x6c7967656e657261 ^ $x, 0x7465646279746573 ^ $y];
    }

    // PHP promotes overflowing sums to doubles. Add 32-bit halves, carrying into the high word.
    private static function add(int $a, int $b): int
    {
        $low = ($a & 0xffffffff) + ($b & 0xffffffff);
        return ((($a >> 32) + ($b >> 32) + ($low >> 32)) << 32) | ($low & 0xffffffff);
    }

    private static function rotate(int $x, int $n): int
    {
        return ($x << $n) | (($x >> (64 - $n)) & ((1 << $n) - 1));
    }

    private static function rounds(int &$a, int &$b, int &$c, int &$d, int $count): void
    {
        for ($i = 0; $i < $count; ++$i) {
            $a = self::add($a, $b);
            $b = self::rotate($b, 13) ^ $a;
            $a = self::rotate($a, 32);
            $c = self::add($c, $d);
            $d = self::rotate($d, 16) ^ $c;
            $a = self::add($a, $d);
            $d = self::rotate($d, 21) ^ $a;
            $c = self::add($c, $b);
            $b = self::rotate($b, 17) ^ $c;
            $c = self::rotate($c, 32);
        }
    }

    public function value(string $domain, #[\SensitiveParameter] string $text): string
    {
        [$a, $b, $c, $d] = $this->valueState;
        $input = $domain . "\0" . $text;
        $length = strlen($input);
        $input .= str_repeat("\0", 7 - ($length & 7)) . chr($length & 255);
        foreach (unpack('P*', $input) as $word) {
            $d ^= $word;
            self::rounds($a, $b, $c, $d, 2);
            $a ^= $word;
        }
        $c ^= 0xee;
        self::rounds($a, $b, $c, $d, 4);
        $low = $a ^ $b ^ $c ^ $d;
        $b ^= 0xdd;
        self::rounds($a, $b, $c, $d, 4);
        return bin2hex(pack('P2', $low, $a ^ $b ^ $c ^ $d));
    }

    // Each trigram is exactly three UTF-32LE code points: one full word and a four-byte tail.
    public function trigrams(string $text): array
    {
        $normalized = [2];
        foreach (mb_str_split(mb_substr($text, 0, 512, 'UTF-8'), 1, 'UTF-8') as $char) {
            $point = match (true) {
                ctype_digit($char) => 48,
                preg_match('/^\p{Xps}$/uD', $char) === 1 => 32,
                default => mb_ord(mb_strtolower($char, 'UTF-8'), 'UTF-8'),
            };
            if ($point !== 32 || end($normalized) !== 32) {
                $normalized[] = $point;
            }
        }
        $normalized[] = 3;
        $grams = [];
        for ($i = 2, $n = count($normalized); $i < $n; ++$i) {
            [$a, $b, $c, $d] = $this->gramState;
            $word = $normalized[$i - 2] | ($normalized[$i - 1] << 32);
            $tail = $normalized[$i] | (12 << 56);
            $d ^= $word;
            self::rounds($a, $b, $c, $d, 1);
            $a ^= $word;
            $d ^= $tail;
            self::rounds($a, $b, $c, $d, 1);
            $a ^= $tail;
            $c ^= 0xff;
            self::rounds($a, $b, $c, $d, 3);
            $grams[] = ($a ^ $b ^ $c ^ $d) & 4095;
        }
        sort($grams, SORT_NUMERIC);
        return $grams;
    }
}
