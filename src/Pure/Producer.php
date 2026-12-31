<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Client;
use Ember\Protobuf as Pb;
use phpseclib3\Crypt\RSA;
use RuntimeException;
use UnexpectedValueException;

/** @internal The worker's service-only equivalent of edge-core. No network or disk access. */
final class Producer
{
    private Hashes $hash;
    private HttpObservation $http;
    private Access $access;
    private Traces $traces;
    private string $node;
    private int $version;
    private \OpenSSLAsymmetricKey|RSA\PublicKey $public;

    public static function registration(#[\SensitiveParameter] string $bytes): array
    {
        $reg = Wire::one($bytes, [1 => 2, 2 => 2, 3 => 2, 4 => 2, 5 => 0]);
        foreach ([1, 2] as $tag) {
            if (!preg_match('/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/D', $reg[$tag] ?? '')
                || $reg[$tag] === '00000000-0000-0000-0000-000000000000') {
                throw new UnexpectedValueException('Invalid instance or node');
            }
        }
        if (strlen($reg[3] ?? '') !== 32 || ($reg[5] ?? 0) <= 0 || $reg[5] > 0xffffffff
            || !str_starts_with($reg[4] ?? '', '-----BEGIN PUBLIC KEY-----') || strlen($reg[4]) > 4096) {
            throw new UnexpectedValueException('Invalid registration');
        }
        $key = openssl_pkey_get_public($reg[4]);
        $info = $key ? openssl_pkey_get_details($key) : false;
        if (!$info || $info['type'] !== OPENSSL_KEYTYPE_RSA || $info['bits'] !== 3072) {
            throw new UnexpectedValueException('Invalid sealing key');
        }
        return $reg;
    }

    public function __construct(#[\SensitiveParameter] string $registration,
        private readonly Redaction $redaction = new Redaction())
    {
        $reg = self::registration($registration);
        $this->node = hex2bin(str_replace('-', '', $reg[2]));
        $this->version = $reg[5];
        $this->hash = new Hashes($reg[3]);
        sodium_memzero($reg[3]);
        $this->http = new HttpObservation($this->hash);
        $this->access = new Access($this->hash, $redaction);
        $this->traces = new Traces($this->hash, $redaction);
        // PHP added explicit OAEP digest selection in 8.5. Never fall back to OpenSSL's SHA-1 default.
        $this->public = PHP_VERSION_ID >= 80500 ? openssl_pkey_get_public($reg[4])
            : RSA::loadPublicKey($reg[4])->withPadding(RSA::ENCRYPTION_OAEP)->withHash('sha256')->withMGFHash('sha256');
    }

    public function __debugInfo(): array
    {
        return ['keyId' => $this->hash->id];
    }

    public function compatible(self $previous): bool
    {
        return $this->node === $previous->node && $this->hash->id === $previous->hash->id
            && $this->version >= $previous->version;
    }

    private function wrap(#[\SensitiveParameter] string $key): string
    {
        if ($this->public instanceof \OpenSSLAsymmetricKey) {
            if (!openssl_public_encrypt($key, $wrapped, $this->public, OPENSSL_PKCS1_OAEP_PADDING, 'sha256')) {
                throw new RuntimeException('Key wrapping failed');
            }
        } else {
            $wrapped = $this->public->encrypt($key);
        }
        if (strlen($wrapped) !== 384) {
            throw new RuntimeException('Bad wrapped key');
        }
        return $wrapped;
    }

    private function encrypt(#[\SensitiveParameter] string $dataKey, string $id, int $ordinal,
        #[\SensitiveParameter] string $raw): string
    {
        $n = pack('N', $ordinal);
        $key = hash_hkdf('sha256', $dataKey, 32, 'ember/v1/seal/item' . $n);
        try {
            $cipher = openssl_encrypt($raw, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, str_repeat("\0", 12),
                $tag, $this->node . $id . $n);
            if ($cipher === false || strlen($tag) !== 16) {
                throw new RuntimeException('Evidence encryption failed');
            }
            return $cipher . $tag;
        } finally {
            sodium_memzero($key);
        }
    }

    private static function pid(?string $process, int $tag): string
    {
        if ($process === null) {
            return '';
        }
        $pid = Wire::one($process, [1 => 0])[1] ?? 0;
        if ($pid < 1 || $pid > 0xffffffff) {
            throw new UnexpectedValueException('Invalid process');
        }
        return Pb::uint($tag, $pid);
    }

    /** Input is a CaptureBatch. Count invalid submissions, not individual spans of a rejected export. */
    public function seal(#[\SensitiveParameter] string $batch, int &$dropped = 0, int $until = PHP_INT_MAX): string
    {
        if ($batch === '' || strlen($batch) > 2 << 20) {
            throw new UnexpectedValueException('Invalid local batch');
        }
        $dropped = $ordinal = $expanded = 0;
        $id = substr(pack('J', (int) (microtime(true) * 1000)), 2) . random_bytes(10);
        $id[6] = chr((ord($id[6]) & 15) | 0x70);
        $id[8] = chr((ord($id[8]) & 63) | 0x80);
        $dataKey = random_bytes(32);
        $result = Pb::bytes(3, $this->node) . Pb::str(4, $this->hash->id) . Pb::bytes(8, $id)
            . Pb::uint(9, $this->version) . Pb::bytes(10, $this->wrap($dataKey));
        $resources = [];
        try {
            foreach (Wire::fields($batch, Queue::SLOTS) as [$tag, $type, $capture]) {
                if (hrtime(true) >= $until) {
                    throw new RuntimeException('Worker deadline');
                }
                try {
                    if ($tag !== 1 || $type !== 2) {
                        throw new UnexpectedValueException('Invalid capture');
                    }
                    $item = Wire::one($capture, [1 => 2, 2 => 2, 3 => 2]);
                    if (count($item) !== 1 || isset($item[3])) {
                        throw new UnexpectedValueException('Expected one event or trace export');
                    }
                    if (isset($item[1])) {
                        $raw = $item[1];
                        if (strlen($raw) > Client::MAX_SUBMISSION + 16) {
                            throw new UnexpectedValueException('Oversize HTTP event');
                        }
                        $event = Wire::one($raw, [7 => 2, 13 => 2, 23 => 2]);
                        $pid = self::pid($event[13] ?? null, 3);
                        if (isset($event[7])) {
                            $raw = HttpObservation::upgrade($raw, $event[7]);
                        }
                        // What the database answered: only the observation says something of it.
                        if (isset($event[23])) {
                            $raw = HttpObservation::without($raw, 23);
                        }
                        $raw = $this->redaction->event($raw);
                        $observation = $this->http->observe($raw)
                            . (isset($event[23]) ? $this->access->observe(24, $event[23]) : '');
                        // Only after observing: an observation keeps a secret's type, length and classes.
                        $cipher = $this->encrypt($dataKey, $id, $ordinal, $this->redaction->event($raw, true));
                        $result .= Pb::bytes(11, Pb::uint(1, $ordinal++) . Pb::bytes(2, $observation) . $pid . Pb::bytes(4, $cipher));
                    } else {
                        $trace = Wire::one($item[2], [1 => 2, 2 => 2, 3 => 2]);
                        $pid = self::pid($trace[3] ?? null, 4);
                        // Validate the entire export before consuming any ordinal or item key.
                        $spans = [];
                        foreach ($this->traces->split($trace[1] ?? '', $trace[2] ?? '') as $span) {
                            $expanded += strlen($span[0]) + strlen($span[1]) + strlen($span[2]);
                            if ($expanded > 8 << 20 || count($spans) + $ordinal >= Queue::MAX_BATCH
                                || hrtime(true) >= $until) {
                                throw new UnexpectedValueException('Span budget exceeded');
                            }
                            $spans[] = $span;
                        }
                        if (!$spans) {
                            throw new UnexpectedValueException('Empty trace export');
                        }
                        foreach ($spans as [$redacted, $resource, $raw]) {
                            $digest = hash('sha256', $resource, true);
                            if (!isset($resources[$digest])) {
                                $resources[$digest] = true;
                                $result .= Pb::bytes(13, $resource);
                            }
                            $cipher = $this->encrypt($dataKey, $id, $ordinal, $raw);
                            $result .= Pb::bytes(12, Pb::uint(1, $ordinal++) . Pb::bytes(2, $redacted)
                                . Pb::bytes(3, $digest) . $pid . Pb::bytes(5, $cipher));
                        }
                        unset($spans);
                    }
                    if (strlen($result) > 12 << 20) {
                        throw new RuntimeException('Batch budget exceeded');
                    }
                } catch (UnexpectedValueException $e) {
                    ++$dropped;
                }
            }
        } finally {
            sodium_memzero($dataKey);
        }
        return !$ordinal ? '' : $result . Pb::uint(7, $dropped);
    }
}
