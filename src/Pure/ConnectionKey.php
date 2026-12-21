<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Protobuf as Pb;
use RuntimeException;

/** @internal The checksummed ConnectionKey. Never expose the seed in dumps, serialization or errors. */
final class ConnectionKey
{
    private const PREFIX = 'emberkey1_';
    private const MAX_KEY = 4096;
    private const MAX_TOKEN = 8192;
    private const WHITESPACE = " \t\r\n\v\f";
    private ?\SensitiveParameterValue $seed;

    private function __construct(
        public readonly string $url,
        public readonly string $credential,
        public readonly ?string $tokenFile,
        #[\SensitiveParameter] ?string $seed,
    ) {
        $this->seed = $seed === null ? null : new \SensitiveParameterValue($seed);
    }

    public function __debugInfo(): array
    {
        return ['credential' => $this->credential];
    }
    public function __destruct()
    {
        if ($this->seed !== null) {
            $bytes = $this->seed->getValue();
            $this->seed = null;
            sodium_memzero($bytes);
        }
    }

    /** Local regular files only, including projected secrets whose symlink target can rotate. */
    private static function readFile(#[\SensitiveParameter] string $path, int $limit): string
    {
        if ($path === '' || str_contains($path, "\0") || str_contains($path, '://')) {
            throw new RuntimeException('Invalid Ember credential file');
        }
        clearstatcache(true, $path);
        if (!@is_file($path)) {
            throw new RuntimeException('Invalid Ember credential file');
        }
        $file = @fopen($path, 'rbn'); // nonblocking if replaced with a FIFO
        if ($file === false) {
            throw new RuntimeException('Unreadable Ember credential file');
        }
        try {
            $stat = @fstat($file);
            if ($stat && ($stat['mode'] & 0170000) === 0100000 && $stat['size'] <= $limit) {
                $bytes = @stream_get_contents($file, $limit + 1);
                if ($bytes !== false && strlen($bytes) === $stat['size']) {
                    return $bytes;
                }
            }
            throw new RuntimeException('Invalid Ember credential file');
        } finally {
            fclose($file);
        }
    }

    /**
     * Apply the producer's transport policy in addition to the portable connection-key format. A non-empty
     * $apiUrl replaces the key's edge API URL, under the same rules.
     */
    public static function read(#[\SensitiveParameter] string $path, string $apiUrl = ''): self
    {
        if (!str_starts_with($path, '/')) {
            throw new RuntimeException('Expected an absolute Ember connection key path');
        }
        $text = self::readFile($path, self::MAX_KEY * 2);
        try {
            $key = self::decode($text, $apiUrl);
        } finally {
            sodium_memzero($text);
        }
        if ($key->tokenFile === '') {
            throw new RuntimeException('Federated enrollment requires a token file');
        }
        if (strtolower(parse_url($key->url, PHP_URL_SCHEME)) === 'http' && getenv('EMBER_ALLOW_INSECURE_HTTP') !== '1') {
            $host = trim(parse_url($key->url, PHP_URL_HOST), '[]');
            $ip = @inet_pton($host);
            if ($ip !== false && str_starts_with($ip, str_repeat("\0", 10) . "\xff\xff")) {
                $ip = substr($ip, 12);
            }
            if ($ip === false || !((strlen($ip) === 4 && $ip[0] === "\x7f") || $ip === inet_pton('::1'))) {
                throw new RuntimeException('Ember requires HTTPS outside loopback');
            }
        }
        return $key;
    }

    public static function decode(#[\SensitiveParameter] string $text, string $apiUrl = ''): self
    {
        $text = trim($text, self::WHITESPACE);
        if (strlen($text) > self::MAX_KEY || !str_starts_with($text, self::PREFIX)) {
            throw new RuntimeException('Invalid Ember connection key');
        }
        try {
            $bytes = sodium_base642bin(substr($text, strlen(self::PREFIX)), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
            $wire = substr($bytes, 0, -4);
            if (hash('crc32b', $wire, true) !== substr($bytes, -4)) {
                throw new RuntimeException('Invalid Ember connection key');
            }
            $fields = Wire::one($wire, [1 => 2, 2 => 2, 3 => 2, 4 => 2]);
            $url = $fields[1] ?? '';
            $token = isset($fields[4]) ? (Wire::one($fields[4], [1 => 2])[1] ?? '') : null;
            if (!self::validUrl($url) || strlen($fields[2] ?? '') !== 16 || isset($fields[3]) === isset($fields[4])
                || (isset($fields[3]) && strlen($fields[3]) !== SODIUM_CRYPTO_SIGN_SEEDBYTES)
                || ($token !== null && (strlen($token) > 4096 || str_contains($token, "\0") || !preg_match('//u', $token)))) {
                throw new RuntimeException('Invalid Ember connection key');
            }
            $apiUrl = trim($apiUrl, self::WHITESPACE);
            if ($apiUrl !== '') {
                if (!self::validUrl($apiUrl)) {
                    throw new RuntimeException('Invalid Ember API URL: ' . $apiUrl);
                }
                $url = $apiUrl;
            }
            $hex = bin2hex($fields[2]);
            $id = substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4)
                . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20);
            return new self($url, $id, $token, $fields[3] ?? null);
        } catch (\SodiumException | \UnexpectedValueException) {
            throw new RuntimeException('Invalid Ember connection key');
        } finally {
            sodium_memzero($text);
            if (isset($bytes)) {
                sodium_memzero($bytes);
                sodium_memzero($wire);
            }
            if (isset($fields[3])) {
                sodium_memzero($fields[3]);
            }
        }
    }

    /** Keep PHP and curl in agreement on the authority, and sign the path verbatim. */
    private static function validUrl(string $url): bool
    {
        $pattern = '~\Ahttps?://(\[[0-9a-f:.]+\]|[a-z0-9_.-]+)(?::([0-9]{1,5}))?(?:/[^\x00-\x20\x7f-\xff?#\\\\]*)?\z~i';
        if (!preg_match($pattern, $url, $m)) {
            return false;
        }
        return (!isset($m[2]) || ((int) $m[2] > 0 && (int) $m[2] <= 65535))
            && ($m[1][0] !== '[' || filter_var(substr($m[1], 1, -1), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false);
    }

    /** Canonical text form. Like the input file, the result must never be logged. */
    public function encode(): string
    {
        $wire = Pb::str(1, $this->url) . Pb::bytes(2, hex2bin(str_replace('-', '', $this->credential)))
            . ($this->seed !== null ? Pb::bytes(3, $this->seed->getValue()) : Pb::bytes(4, Pb::str(1, $this->tokenFile)));
        $wire .= hash('crc32b', $wire, true);
        $text = self::PREFIX . sodium_bin2base64($wire, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        sodium_memzero($wire);
        return $text;
    }

    public function queueSeed(string $node): string
    {
        if ($this->seed === null) {
            throw new RuntimeException('Federated enrollment requires a separate queue seed');
        }
        return hash_hkdf('sha256', $this->seed->getValue(), 32, "ember/v1/php/local-queue\0" . $node);
    }

    /** Federated tokens may rotate between attempts. Never keep one on the connection. */
    public function registrationHeaders(string $path, string $body, int $created): array
    {
        if ($this->seed !== null) {
            return (new SigningKey($this->seed->getValue()))->headers($path, $body, $this->credential, $created);
        }
        $bytes = self::readFile($this->tokenFile, self::MAX_TOKEN + 512);
        $token = trim($bytes, self::WHITESPACE);
        sodium_memzero($bytes);
        try {
            if (!preg_match('/\A[\x21-\x7e]{1,8192}\z/', $token)) {
                throw new RuntimeException('Invalid Ember enrollment token');
            }
            return ['Authorization: Bearer ' . $token];
        } finally {
            sodium_memzero($token);
        }
    }
}
