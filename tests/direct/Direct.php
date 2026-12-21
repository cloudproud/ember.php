<?php

declare(strict_types=1);

use Ember\Protobuf as Pb;
use Ember\Pure\Platform;
use Ember\Pure\Producer;
use Ember\Pure\SigningKey;
use Ember\Pure\Wire;

/** Experimental FPM sender. The front controller, not an output handler, owns response completion. */
final class Direct
{
    private const BUDGET_MS = 100;

    public static function finish(#[SensitiveParameter] string $keyFile, string $node,
        #[SensitiveParameter] string $submission): string
    {
        if (!function_exists('fastcgi_finish_request') || !fastcgi_finish_request()) {
            return 'unsupported';
        }
        if (!function_exists('apcu_enabled') || !apcu_enabled()) {
            return 'no-cache';
        }
        $until = hrtime(true) + self::BUDGET_MS * 1000000;
        $left = static fn() => max(0, intdiv($until - hrtime(true), 1000000));
        try {
            $platform = new Platform($keyFile, $node);
            $key = $platform->instanceCacheKey();
            $slot = 'ember:direct:' . hash('sha256', $key);
            $breaker = $slot . ':backoff';
            $retryAt = apcu_fetch($breaker);
            if ($retryAt && $retryAt > hrtime(true)) {
                return 'backoff';
            }
            // Do not wait on registration or pile up probes after an outage.
            $cached = apcu_fetch($slot);
            if ($retryAt || $cached === false) {
                $lease = $slot . ':probe';
                if (!apcu_add($lease, 1, 2)) {
                    return 'busy';
                }
                $held = true;
                $cached = apcu_fetch($slot);
            }
            $registered = self::registration($platform, $slot, $key, $cached, $left);
            $producer = new Producer($registered);
            // Http::submission frames one event. The originating FPM process owns the PID field.
            $event = Wire::one(substr($submission, 1), [1 => 2])[1];
            $batch = Pb::bytes(1, Pb::bytes(1, $event . Pb::bytes(13, Pb::uint(1, getmypid()))));
            $invalid = 0;
            $sealed = $producer->seal($batch, $invalid, $until);
            if ($invalid || $sealed === '') {
                return 'invalid';
            }
            $status = $platform->post($sealed, bin2hex(random_bytes(16)), $left());
            if ($status === 204) {
                if ($retryAt) {
                    apcu_delete($breaker);
                }
                return 'ack';
            }
            if ($status === 401) {
                apcu_delete($slot);
            }
            $reason = $status ? "http-$status" : 'transport';
        } catch (Throwable $e) {
            $reason = 'failure';
        } finally {
            if (isset($registered)) {
                sodium_memzero($registered);
            }
            if (isset($key)) {
                sodium_memzero($key);
            }
            if (isset($reason, $breaker)) {
                $seconds = max(1, $platform->retryAfter());
                apcu_store($breaker, hrtime(true) + $seconds * 1000000000, $seconds + 5);
            }
            if (isset($held)) {
                apcu_delete($lease);
            }
        }
        return $reason;
    }

    /** The shared cache holds only authenticated ciphertext, never plaintext seeds or tenant hash keys. */
    private static function registration(Platform $platform, string $slot, #[SensitiveParameter] string $key,
        string|false $cached, Closure $left): string
    {
        try {
            if ($cached !== false) {
                $n = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
                $plain = sodium_crypto_secretbox_open(substr($cached, $n), substr($cached, 0, $n), $key);
                if ($plain === false) {
                    apcu_delete($slot);
                    throw new RuntimeException('Invalid instance cache');
                }
                $seed = substr($plain, 0, 32);
                $registered = substr($plain, 40);
                $platform->resume(new SigningKey($seed), $registered, unpack('q', $plain, 32)[1]);
                return $registered;
            }
            if (!$left()) {
                throw new RuntimeException('Registration deadline');
            }
            $seed = random_bytes(32);
            $registered = $platform->register($left(), new SigningKey($seed));
            $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            $plain = $seed . pack('q', $platform->clockOffset()) . $registered;
            if (!apcu_store($slot, $nonce . sodium_crypto_secretbox($plain, $nonce, $key), 3600)) {
                throw new RuntimeException('Cannot cache registration');
            }
            return $registered;
        } finally {
            if (isset($seed)) {
                sodium_memzero($seed);
            }
            if (is_string($plain ?? null)) {
                sodium_memzero($plain);
            }
        }
    }
}
