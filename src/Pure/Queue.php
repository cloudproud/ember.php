<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Client;
use Ember\Protobuf as Pb;
use RuntimeException;
use UnexpectedValueException;

/** @internal One private local directory per service. No network or worker lock on the request path. */
final class Queue
{
    public const SLOTS = 256;
    private const MAX_AGE = 900;
    private const HEADER = 24; // time, pid, private request id
    private const MAX_BOX = Client::MAX_SUBMISSION + self::HEADER + SODIUM_CRYPTO_BOX_SEALBYTES;

    public static function check(string $dir): void
    {
        if (!str_starts_with($dir, '/') || realpath($dir) !== $dir || !is_dir($dir) || (fileperms($dir) & 0777) !== 0700) {
            throw new RuntimeException('Use a private, absolute local queue directory (0700)');
        }
    }

    public static function prepare(string $dir, string $pin): void
    {
        self::check($dir);
        $identity = $dir . '/identity';
        if (is_file($identity)) {
            self::identify($dir, $pin);
            return;
        }
        if (count(scandir($dir)) !== 2) {
            throw new RuntimeException('Prepare an empty queue directory');
        }
        for ($i = 0; $i < self::SLOTS; ++$i) {
            fclose(fopen("$dir/$i", 'xb'));
        }
        fclose(fopen($dir . '/worker', 'xb'));
        if (file_put_contents($identity, hash('sha256', $pin)) !== 64) {
            throw new RuntimeException('Failed to prepare queue');
        }
    }

    public static function identify(string $dir, string $pin): void
    {
        $path = $dir . '/identity';
        if (!preg_match('/^[0-9a-f]{64}$/D', $pin) || is_link($path) || !is_file($path)
            || file_get_contents($path, false, null, 0, 65) !== hash('sha256', $pin)) {
            throw new RuntimeException('Queue not prepared for this key');
        }
    }

    /** Never follow a link to a different file or wait for an occupied slot. */
    public static function lock(string $path)
    {
        clearstatcache(true, $path);
        if (is_link($path) || !is_file($path)) {
            return null;
        }
        $file = fopen($path, 'r+bn');
        if (!$file) {
            return null;
        }
        $stat = fstat($file);
        if ($stat && $stat['nlink'] === 1 && ($stat['mode'] & 0170000) === 0100000 && flock($file, LOCK_EX | LOCK_NB)) {
            return $file;
        }
        fclose($file);
        return null;
    }

    public static function push(string $dir, string $pin, #[\SensitiveParameter] string $submission, string $request): bool
    {
        if (strlen($submission) > Client::MAX_SUBMISSION || !preg_match('/^[a-f0-9]{32}$/D', $request)) {
            return false;
        }
        self::check($dir);
        self::identify($dir, $pin);
        $start = random_int(0, self::SLOTS - 1);
        for ($i = 0; $i < 8; ++$i) {
            $slot = self::lock($dir . '/' . (($start + $i) % self::SLOTS));
            if (!$slot) {
                continue;
            }
            try {
                if (fstat($slot)['size'] !== 0) {
                    continue;
                }
                $box = sodium_crypto_box_seal(pack('N2', time(), getmypid()) . hex2bin($request) . $submission, hex2bin($pin));
                if (fwrite($slot, $box) !== strlen($box) || !fflush($slot)) {
                    ftruncate($slot, 0);
                    return false;
                }
                return true;
            } finally {
                fclose($slot);
            }
        }
        return false;
    }

    /** Consume at most one bounded set. Release all slot locks before parsing, enrollment or delivery. */
    public static function take(string $dir, #[\SensitiveParameter] string $pair, int $limit, int $bytes, int $until,
        int &$dropped): array
    {
        $items = [];
        $start = random_int(0, self::SLOTS - 1);
        for ($i = 0; $i < self::SLOTS && count($items) + $dropped < $limit && hrtime(true) < $until; ++$i) {
            $slot = self::lock($dir . '/' . (($start + $i) % self::SLOTS));
            if (!$slot) {
                continue;
            }
            try {
                $size = fstat($slot)['size'];
                if (!$size || ($size <= self::MAX_BOX && $size > $bytes)) {
                    continue;
                }
                $box = $size > self::MAX_BOX ? '' : stream_get_contents($slot, $size);
                if (!ftruncate($slot, 0)) {
                    throw new RuntimeException('Cannot consume queue');
                }
            } finally {
                fclose($slot);
            }
            $bytes -= min($bytes, $size);
            try {
                $plain = strlen($box) > self::HEADER + SODIUM_CRYPTO_BOX_SEALBYTES
                    ? sodium_crypto_box_seal_open($box, $pair) : false;
                if ($plain === false) {
                    throw new UnexpectedValueException('Invalid queue ciphertext');
                }
                $items[] = self::capture($plain);
            } catch (UnexpectedValueException | \SodiumException $e) {
                ++$dropped;
            } finally {
                if (is_string($plain ?? null)) {
                    sodium_memzero($plain);
                }
            }
        }
        return $items;
    }

    private static function capture(#[\SensitiveParameter] string $plain): string
    {
        [, $at, $pid] = unpack('N2', $plain);
        $request = bin2hex(substr($plain, 8, 16));
        if (!$pid || $at > time() + 60 || $at < time() - self::MAX_AGE || $plain[self::HEADER] !== "\x01"
            || $request === str_repeat('0', 32)) {
            throw new UnexpectedValueException('Invalid or stale submission');
        }
        $fields = iterator_to_array(Wire::fields(substr($plain, self::HEADER + 1), 1));
        if (!$fields || $fields[0][1] !== 2) {
            throw new UnexpectedValueException('Invalid submission');
        }
        [$tag, , $data] = $fields[0];
        $process = Pb::uint(1, $pid);
        if ($tag === 1) {
            $event = Wire::one($data, [12 => 2, 13 => 2]);
            if (($event[12] ?? '') === $request && !isset($event[13])) {
                return Pb::bytes(1, $data . Pb::bytes(13, $process));
            }
        } elseif ($tag === 4) {
            return Pb::bytes(2, Pb::bytes(1, $data) . Pb::str(2, $request) . Pb::bytes(3, $process));
        } elseif ($tag === 3) {
            $signal = Wire::one($data, [1 => 0, 2 => 2, 3 => 0, 4 => 2]);
            if (($signal[1] ?? 0) === 3 && ($signal[2] ?? '') === $request && isset($signal[3], $signal[4])) {
                return Pb::bytes(3, Pb::str(1, $request) . Pb::str(2, $signal[4]) . Pb::uint(3, $signal[3])
                    . Pb::uint(4, $at * 1000) . Pb::bytes(5, $process));
            }
        }
        throw new UnexpectedValueException('Invalid queue item');
    }
}
