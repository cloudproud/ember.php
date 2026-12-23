<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Protobuf as Pb;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** A scheduled PHP sender. Never drain it inside a visitor's request. */
final class Worker
{
    private ?Platform $platform = null;
    private ?Redaction $redaction = null;
    private ?Producer $producer = null;
    private ?int $pid = null;
    private int $retryAt = 0;
    private ?int $lastSuccess = null;

    /**
     * @param string $redact rules for the values to remove before hashing and sealing (docs/contract.md, "Redaction")
     * @param string $identityKeyFile absolute path of the HMAC key that replaces users, client addresses and actors
     */
    public function __construct(
        private string $queueDir,
        #[\SensitiveParameter] private string $keyFile,
        private string $node,
        #[\SensitiveParameter] private ?string $queueSeed = null,
        private string $apiUrl = '',
        private string $redact = '',
        private string $identityKeyFile = ''
    ) {
    }

    public function __debugInfo(): array
    {
        return ['node' => $this->node];
    }

    public function __serialize(): array
    {
        throw new RuntimeException('Workers cannot be persisted');
    }

    public function __destruct()
    {
        if ($this->queueSeed !== null && function_exists('sodium_memzero')) {
            sodium_memzero($this->queueSeed);
        }
    }

    /** @return list<string> Missing worker dependencies, independent of the queue's health. */
    public static function missing(): array
    {
        $missing = [];
        if (PHP_INT_SIZE !== 8 || PHP_VERSION_ID < 80200) {
            $missing[] = '64-bit PHP 8.2+';
        }
        foreach (['sodium', 'openssl', 'curl', 'mbstring', 'ctype'] as $name) {
            if (!extension_loaded($name)) {
                $missing[] = 'ext-' . $name;
            }
        }
        if (PHP_VERSION_ID < 80500 && !class_exists(\phpseclib3\Crypt\RSA::class)) {
            $missing[] = 'phpseclib/phpseclib:^3.0.49';
        }
        return $missing;
    }

    private function queueKeys(): string
    {
        if (self::missing()) {
            throw new RuntimeException('Missing PHP worker requirements');
        }
        if ($this->pid !== getmypid()) {
            $this->platform = new Platform($this->keyFile, $this->node, '', $this->apiUrl);
            $this->producer = null;
            $this->pid = getmypid();
        }
        if ($this->queueSeed !== null && strlen($this->queueSeed) !== 32) {
            throw new RuntimeException('Invalid queue seed');
        }
        $seed = $this->queueSeed === null ? $this->platform->queueSeed()
            : hash_hkdf('sha256', $this->queueSeed, 32, "ember/v1/php/local-queue\0" . $this->node);
        try {
            return sodium_crypto_box_seed_keypair($seed);
        } finally {
            sodium_memzero($seed);
        }
    }

    /** Provision the queue and its public key offline. Repeating setup never replaces another worker's key. */
    public function prepare(): void
    {
        set_error_handler(static fn() => true);
        try {
            $pair = $this->queueKeys();
            $this->redaction ??= Redaction::load($this->redact, $this->identityKeyFile);
            Queue::prepare($this->queueDir, sodium_crypto_box_publickey($pair));
        } catch (InvalidArgumentException $e) {
            throw new RuntimeException('Cannot prepare queue: ' . $e->getMessage());
        } catch (Throwable $e) {
            throw new RuntimeException('Cannot prepare queue: check requirements, key, node and private directory');
        } finally {
            if (isset($pair)) {
                sodium_memzero($pair);
            }
            restore_error_handler();
        }
    }

    /** Last acknowledged delivery in Unix seconds, or null if unknown, unavailable or currently draining. */
    public static function lastSuccess(string $queueDir): ?int
    {
        set_error_handler(static fn() => true);
        try {
            Queue::publicKey($queueDir);
            $file = Queue::lock($queueDir . '/worker', true);
            return $file ? self::state($file)[1] : null;
        } catch (Throwable $e) {
            return null;
        } finally {
            if (isset($file) && is_resource($file)) {
                fclose($file);
            }
            restore_error_handler();
        }
    }

    private static function state($file): array
    {
        $state = fread($file, 64);
        if (!preg_match('/^([0-9]{1,12}) ([0-9]{1,12})$/D', $state, $m)) {
            return [0, null];
        }
        return [(int) $m[1], (int) $m[2] ?: null];
    }

    /** Counts are local submissions, not spans. Only an HTTP 204 counts as acceptance. */
    public function runOnce(int $timeoutMs = 4000, int $maxItems = 64, int $maxBytes = 1048576): array
    {
        $accepted = $dropped = $pending = 0;
        $reason = 'configuration';
        $until = hrtime(true) + max(0, min(30000, $timeoutMs)) * 1000000;
        set_error_handler(static fn() => true);
        try {
            $pair = $this->queueKeys();
            $reason = 'redaction'; // before anything leaves the queue
            $this->redaction ??= Redaction::load($this->redact, $this->identityKeyFile);
            $reason = 'configuration';
            Queue::publicKey($this->queueDir, sodium_crypto_box_publickey($pair));
            $lock = Queue::lock($this->queueDir . '/worker');
            if ($lock === null) {
                $reason = 'busy';
            } elseif ($lock !== false) {
                [$this->retryAt, $this->lastSuccess] = self::state($lock);
                if ($this->retryAt > time()) {
                    $reason = 'backoff';
                } else {
                    $items = Queue::take($this->queueDir, $pair, min($maxItems, Queue::SLOTS),
                        min($maxBytes, 1 << 20), $until, $dropped);
                    $pending = count($items);
                    $reason = $dropped ? 'invalid' : 'empty';
                    if ($pending) {
                        $batch = '';
                        foreach ($items as $item) {
                            $batch .= Pb::bytes(1, $item);
                        }
                        unset($items, $item);
                        $reason = $this->deliver($batch, $until, $pending, $dropped);
                        if ($reason === 'ok') {
                            $accepted = $pending;
                            $pending = 0;
                            $this->lastSuccess = time();
                        }
                        rewind($lock);
                        ftruncate($lock, 0);
                        fwrite($lock, $this->retryAt . ' ' . (int) $this->lastSuccess);
                    }
                }
            }
        } catch (Throwable $e) {
            if ($reason === 'redaction') {
                error_log('Ember sends nothing: ' . $e->getMessage());
            } else {
                $reason = $pending ? 'processing' : 'configuration';
            }
        } finally {
            if (isset($pair)) {
                sodium_memzero($pair);
            }
            if (isset($lock) && is_resource($lock)) {
                fclose($lock);
            }
            restore_error_handler();
        }
        return ['accepted' => $accepted, 'dropped' => $pending + $dropped,
            'reason' => $reason, 'lastSuccess' => $this->lastSuccess];
    }

    private function deliver(#[\SensitiveParameter] string $batch, int $until, int &$pending, int &$dropped): string
    {
        $sealed = null;
        $previous = null;
        $retriedClock = false;
        $id = bin2hex(random_bytes(16));
        $remaining = static fn() => intdiv($until - hrtime(true), 1000000);
        for ($attempt = 0; $attempt < 3; ++$attempt) {
            if ($remaining() <= 0) {
                return 'deadline';
            }
            $status = 0;
            if (!$this->producer) {
                $offset = $this->platform->clockOffset();
                try {
                    $registration = $this->platform->register($remaining());
                    try {
                        $next = new Producer($registration, $this->redaction);
                    } finally {
                        sodium_memzero($registration);
                    }
                    if ($previous && !$next->compatible($previous)) {
                        return 'registration';
                    }
                    $this->producer = $next;
                } catch (RuntimeException $e) {
                    $status = $e->getCode();
                    if ($status === 401 && !$retriedClock && $this->platform->clockOffset() !== $offset) {
                        $retriedClock = true;
                        continue;
                    }
                }
            }
            if ($this->producer) {
                if ($sealed === null) {
                    $invalid = 0;
                    $sealed = $this->producer->seal($batch, $invalid, $until);
                    $pending -= $invalid;
                    $dropped += $invalid;
                    if ($sealed === '') {
                        return 'invalid';
                    }
                }
                if ($remaining() <= 0) {
                    return 'deadline';
                }
                $status = $this->platform->post($sealed, $id, $remaining());
                if ($status === 204) {
                    $this->retryAt = 0;
                    return 'ok';
                }
                if ($status === 401) {
                    $previous = $this->producer;
                    $this->producer = null;
                    continue;
                }
            }
            if ($status === 429 || ($status === 503 && $this->platform->retryAfter() > 0)) {
                $this->retryAt = time() + max(1, $this->platform->retryAfter());
                return 'backoff';
            }
            if ($status > 0 && $status < 500 && $status !== 408) {
                return $this->producer ? 'rejected' : 'registration';
            }
            $wait = 100 << $attempt;
            if ($attempt < 2 && $remaining() > $wait) {
                usleep($wait * 1000);
            } else {
                break;
            }
        }
        return $this->producer ? 'unavailable' : 'registration';
    }
}
