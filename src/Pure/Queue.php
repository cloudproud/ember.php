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
    /** Events and spans one sealed batch holds, with room for the database bindings of every slot. */
    public const MAX_BATCH = 4096 - self::SLOTS;
    private const MAX_AGE = 900;
    private const HEADER = 24; // time, pid, private request id
    private const MAX_BOX = Client::MAX_SUBMISSION + self::HEADER + SODIUM_CRYPTO_BOX_SEALBYTES;

    private static function owner(string $dir): int
    {
        clearstatcache(true, $dir);
        if (!str_starts_with($dir, '/') || realpath($dir) !== $dir || !is_dir($dir)
            || (fileperms($dir) & 0777) !== 0700 || ($owner = fileowner($dir)) === false
            || (function_exists('posix_geteuid') && posix_geteuid() !== $owner)) {
            throw new RuntimeException('Use a private, owner-only local queue directory (0700)');
        }
        return $owner;
    }

    /** Only single-link regular files owned by the queue account can supply the encryption key. */
    private static function metadata(string $path, int $owner): string
    {
        clearstatcache(true, $path);
        if (is_link($path) || !is_file($path) || !($file = fopen($path, 'rbn'))) {
            throw new RuntimeException('Missing queue metadata');
        }
        try {
            $s = fstat($file);
            if (!$s || $s['uid'] !== $owner || $s['nlink'] !== 1 || ($s['mode'] & 0170022) !== 0100000
                || (str_ends_with($path, '/public') && ($s['mode'] & 0777) !== 0400)
                || $s['size'] !== 64 || !preg_match('/^[a-f0-9]{64}$/D', $value = fread($file, 65))) {
                throw new RuntimeException('Invalid queue metadata');
            }
            return $value;
        } finally {
            fclose($file);
        }
    }

    public static function prepare(string $dir, string $public): void
    {
        $owner = self::owner($dir);
        $pin = bin2hex($public);
        $identity = $dir . '/identity';
        $fingerprint = hash('sha256', $pin);
        if (file_exists($identity)) {
            if (self::metadata($identity, $owner) !== $fingerprint) {
                throw new RuntimeException('Queue belongs to a different worker');
            }
        } else {
            if (count(scandir($dir)) !== 2) {
                throw new RuntimeException('Prepare an empty queue directory');
            }
            for ($i = 0; $i < self::SLOTS; ++$i) {
                fclose(fopen("$dir/$i", 'xb'));
            }
            fclose(fopen($dir . '/worker', 'xb'));
            self::publish($identity, $fingerprint);
        }
        if (!file_exists($dir . '/public')) {
            self::publish($dir . '/public', $pin);
        }
        self::publicKey($dir, $public);
    }

    /** Never overwrite another setup's record. Readers reject incomplete or writable public keys. */
    private static function publish(string $path, string $value): void
    {
        $file = fopen($path, 'xb');
        if (!$file) {
            throw new RuntimeException('Cannot create queue metadata');
        }
        try {
            if (fwrite($file, $value) !== 64 || !fflush($file) || !chmod($path, 0400)) {
                unlink($path);
                throw new RuntimeException('Cannot install queue metadata');
            }
        } finally {
            fclose($file);
        }
    }

    /** The worker's separate identity record binds the queue to one credential and node. */
    public static function publicKey(string $dir, ?string $expected = null): string
    {
        $owner = self::owner($dir);
        $pin = self::metadata($dir . '/public', $owner);
        if (hash('sha256', $pin) !== self::metadata($dir . '/identity', $owner)
            || ($expected !== null && $pin !== bin2hex($expected))) {
            throw new RuntimeException('Queue identity mismatch');
        }
        return hex2bin($pin);
    }

    /** Never follow a link to a different file or wait for an occupied slot. */
    public static function lock(string $path, bool $readOnly = false)
    {
        clearstatcache(true, $path);
        if (is_link($path) || !is_file($path)) {
            return null;
        }
        $file = fopen($path, $readOnly ? 'rbn' : 'r+bn');
        if (!$file) {
            return null;
        }
        $stat = fstat($file);
        if ($stat && $stat['nlink'] === 1 && ($stat['mode'] & 0170000) === 0100000
            && flock($file, ($readOnly ? LOCK_SH : LOCK_EX) | LOCK_NB)) {
            return $file;
        }
        fclose($file);
        return null;
    }

    public static function push(string $dir, #[\SensitiveParameter] string $submission, string $request): bool
    {
        if (strlen($submission) > Client::MAX_SUBMISSION || !preg_match('/^[a-f0-9]{32}$/D', $request)) {
            return false;
        }
        $public = self::publicKey($dir);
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
                $box = sodium_crypto_box_seal(pack('N2', time(), getmypid()) . hex2bin($request) . $submission, $public);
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
        $spans = 0;
        $start = random_int(0, self::SLOTS - 1);
        // An export's spans are known only once it is taken: leave room for one more, two full traces of the SDK.
        for ($i = 0; $i < self::SLOTS && count($items) + $dropped < $limit && $spans <= self::MAX_BATCH - 1024
            && hrtime(true) < $until; ++$i) {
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
                $items[] = self::capture($plain, $spans);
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

    private static function capture(#[\SensitiveParameter] string $plain, int &$spans): string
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
            $spans += self::spans($data);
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

    /** ExportTraceServiceRequest.resource_spans.scope_spans.spans; the producer validates the export. */
    private static function spans(#[\SensitiveParameter] string $otlp): int
    {
        $count = 0;
        foreach (Wire::fields($otlp) as [$tag, , $resource]) {
            foreach ($tag === 1 && is_string($resource) ? Wire::fields($resource) : [] as [$tag, , $scope]) {
                foreach ($tag === 2 && is_string($scope) ? Wire::fields($scope) : [] as [$tag]) {
                    $count += (int) ($tag === 2);
                }
            }
        }
        return $count;
    }
}
