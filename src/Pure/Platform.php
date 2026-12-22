<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Protobuf as Pb;
use RuntimeException;

/** @internal One service instance, used only by the delivery worker. Each call makes at most one HTTP request. */
final class Platform
{
    private const PROTOBUF = 'application/x-protobuf';
    private const REGISTER = '/v1/instances';
    private const CAPTURE = '/v1/capture';
    private const MAX_REGISTERED = 65536;
    private const MAX_RETRY_AFTER = 3600;

    private readonly ConnectionKey $connection;
    private readonly string $prefix;
    private readonly string $claims;
    private ?SigningKey $instance = null;
    private string $id;
    private int $offset = 0;
    private int $retryAfter = 0;

    public function __construct(
        #[\SensitiveParameter] string $keyFile,
        private readonly string $node,
        string $name = '',
        string $apiUrl = ''
    ) {
        $host = gethostname() ?: '';
        if (strlen($host) > 256 || !preg_match('/\A[^\s\p{Cc}]+\z/u', $host)) {
            $host = '';
        }
        if ($name === '') {
            $name = $host !== '' ? $host : 'unknown';
        }
        if (!preg_match('/\A[A-Za-z0-9_.-]{1,64}\z/', $node) || strlen($name) > 256
            || !preg_match('/\A[^\p{Cc}]+\z/u', $name)) {
            throw new RuntimeException('Invalid Ember service or instance name');
        }
        $this->connection = ConnectionKey::read($keyFile, $apiUrl);
        $this->prefix = rtrim(parse_url($this->connection->url, PHP_URL_PATH) ?? '', '/');
        $params = ['sdk' => 'php', 'started_at' => gmdate(DATE_RFC3339), 'pid' => (string) getmypid(), 'host' => $host];
        $claims = Pb::str(1, $node) . Pb::str(2, $name);
        foreach ($params as $key => $value) {
            if ($value !== '') {
                $claims .= Pb::bytes(3, Pb::str(1, $key) . Pb::str(2, $value));
            }
        }
        $this->claims = $claims . Pb::str(4, $this->connection->credential);
    }

    public function __debugInfo(): array
    {
        return ['node' => $this->node, 'instance' => $this->id ?? null];
    }
    public function queueSeed(): string
    {
        return $this->connection->queueSeed($this->node);
    }

    /** Scope encrypted in-memory instance state to this endpoint, enrollment credential and service. */
    public function instanceCacheKey(): string
    {
        $seed = $this->queueSeed();
        try {
            return hash_hkdf('sha256', $seed, 32, "ember/v1/php/instance\0" . $this->connection->url
                . "\0" . $this->connection->credential);
        } finally {
            sodium_memzero($seed);
        }
    }

    public function clockOffset(): int
    {
        return $this->offset;
    }

    /** Resume only from authenticated, in-memory registration state. */
    public function resume(SigningKey $key, #[\SensitiveParameter] string $registered, int $offset): void
    {
        $fields = Producer::registration($registered);
        sodium_memzero($fields[3]);
        $this->id = $fields[1];
        $this->instance = $key;
        $this->offset = $offset;
    }

    /** Returns the authenticated, validated InstanceRegistered. The caller must wipe it after use. */
    public function register(int $timeoutMs = 3000, ?SigningKey $key = null): string
    {
        $this->retryAfter = 0;
        $this->instance = null;
        $status = 0;
        try {
            $key ??= new SigningKey();
            $body = $this->claims . Pb::bytes(5, $key->public) . Pb::str(6, 'service');
            $headers = $this->connection->registrationHeaders($this->prefix . self::REGISTER, $body, time() + $this->offset);
            try {
                [$status, $registered] = $this->send(self::REGISTER, $body, $headers, $timeoutMs);
            } finally {
                if ($this->connection->tokenFile !== null) {
                    sodium_memzero($headers[0]);
                }
            }
            if ($status === 201 && $registered !== null) {
                $this->resume($key, $registered, $this->offset);
                return $registered;
            }
        } catch (\Throwable) {
            // Neither decoding errors nor a transport exception's argument trace may expose the response or token.
        }
        if (isset($registered)) {
            sodium_memzero($registered);
        }
        throw new RuntimeException('Ember registration failed', $status);
    }

    /** Sign the sealed bytes unchanged on every attempt. Zero denotes a transport failure. */
    public function post(string $sealed, string $idempotency, int $timeoutMs = 3000): int
    {
        $this->retryAfter = 0;
        if ($this->instance === null || $sealed === '' || strlen($sealed) > (64 << 20)
            || !preg_match('/\A[\x21-\x7e]{1,128}\z/', $idempotency)) {
            return 0;
        }
        $headers = $this->instance->headers($this->prefix . self::CAPTURE, $sealed, $this->id,
            time() + $this->offset, $idempotency);
        $headers[] = 'Idempotency-Key: ' . $idempotency;
        [$status] = $this->send(self::CAPTURE, $sealed, $headers, $timeoutMs);
        if ($status === 401) {
            $this->instance = null;
        }
        return $status;
    }

    public function retryAfter(): int
    {
        return $this->retryAfter;
    }

    private static function httpDate(string $value): ?int
    {
        if (strlen($value) !== 29 || str_contains($value, "\0")) {
            return null;
        }
        $format = 'D, d M Y H:i:s \G\M\T';
        $date = \DateTimeImmutable::createFromFormat($format, $value, new \DateTimeZone('UTC'));
        return $date && $date->format($format) === $value ? $date->getTimestamp() : null;
    }

    private function timing(string $date, string $retry): void
    {
        $now = time();
        $server = self::httpDate($date);
        if ($server !== null && abs($server - ($now + $this->offset)) > 2) {
            $this->offset = $server - $now;
        }
        if (preg_match('/\A[0-9]+\z/', $retry)) {
            $this->retryAfter = min(self::MAX_RETRY_AFTER, (int) $retry);
        } elseif (($until = self::httpDate($retry)) !== null) {
            $this->retryAfter = min(self::MAX_RETRY_AFTER, max(0, $until - ($server ?? $now + $this->offset)));
        }
    }

    /** @return array{int, ?string} HTTP status and, only for completed registration, the response bytes. */
    private function send(string $endpoint, string $body, #[\SensitiveParameter] array $headers, int $timeoutMs): array
    {
        // A zero curl timeout means *unlimited*, never an expired caller deadline.
        if ($timeoutMs <= 0) {
            return [0, null];
        }
        $curl = curl_init(rtrim($this->connection->url, '/') . $endpoint);
        $registration = $endpoint === self::REGISTER;
        $timeoutMs = min(10000, $timeoutMs);
        $headers[] = 'Content-Type: ' . self::PROTOBUF;
        $headers[] = 'Expect:';
        $headerBytes = 0;
        $date = $retry = $reply = '';
        $remaining = $registration ? self::MAX_REGISTERED : 4096;
        if (!$curl || !curl_setopt_array($curl, [
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_PATH_AS_IS => true,
            CURLOPT_PROXY => '',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_CONNECTTIMEOUT_MS => $timeoutMs,
            CURLOPT_TIMEOUT_MS => $timeoutMs,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$headerBytes, &$date, &$retry): int {
                $headerBytes += strlen($line);
                if ($headerBytes > 65536) {
                    return 0;
                }
                if (str_starts_with($line, 'HTTP/')) {
                    $date = $retry = ''; // Ignore interim 1xx response headers.
                } elseif (strncasecmp($line, 'Date:', 5) === 0) {
                    $date = trim(substr($line, 5));
                } elseif (strncasecmp($line, 'Retry-After:', 12) === 0) {
                    $retry = trim(substr($line, 12));
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($curl, #[\SensitiveParameter] string $chunk)
                use (&$remaining, &$reply, $registration): int {
                $remaining -= strlen($chunk);
                if ($remaining < 0) {
                    return 0;
                }
                if ($registration) {
                    $reply .= $chunk;
                }
                return strlen($chunk);
            },
        ])) {
            return [0, null];
        }
        $complete = curl_exec($curl);
        $status = curl_getinfo($curl, CURLINFO_HTTP_CODE);
        $this->timing($date, $retry);
        if ($registration && $complete && $status === 201) {
            $type = (string) curl_getinfo($curl, CURLINFO_CONTENT_TYPE);
            if (strtolower(trim(explode(';', $type, 2)[0])) === self::PROTOBUF) {
                return [$status, $reply];
            }
        }
        sodium_memzero($reply);
        // Keep HTTP refusals even if their error pages exceeded the cap. Never acknowledge a partial success.
        return [!$registration && !$complete && $status < 400 ? 0 : $status, null];
    }
}
