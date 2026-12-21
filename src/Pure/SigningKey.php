<?php

declare(strict_types=1);

namespace Ember\Pure;

/** @internal One in-memory Ed25519 key. Without a seed, generate a fresh instance key. */
final class SigningKey
{
    public readonly string $public;
    private \SensitiveParameterValue $secret;

    public function __construct(#[\SensitiveParameter] ?string $seed = null)
    {
        $pair = $seed === null ? sodium_crypto_sign_keypair() : sodium_crypto_sign_seed_keypair($seed);
        $this->public = sodium_crypto_sign_publickey($pair);
        $this->secret = new \SensitiveParameterValue(sodium_crypto_sign_secretkey($pair));
        sodium_memzero($pair);
    }

    public function __debugInfo(): array
    {
        return [];
    }
    public function __destruct()
    {
        $bytes = $this->secret->getValue();
        unset($this->secret);
        sodium_memzero($bytes);
    }

    /** The edge API profile of RFC 9421. The path and body are the bytes sent, including any base path. */
    public function headers(string $path, string $body, string $id, int $created, ?string $idempotency = null): array
    {
        $digest = 'sha-256=:' . base64_encode(hash('sha256', $body, true)) . ':';
        $components = '"@method" "@path" "content-digest"';
        $base = "\"@method\": POST\n\"@path\": $path\n\"content-digest\": $digest\n";
        if ($idempotency !== null) {
            $components .= ' "idempotency-key"';
            $base .= '"idempotency-key": ' . trim($idempotency) . "\n";
        }
        $params = "($components);created=$created;keyid=\"$id\";alg=\"ed25519\"";
        $base .= '"@signature-params": ' . $params;
        $signature = sodium_crypto_sign_detached($base, $this->secret->getValue());
        return [
            'Content-Digest: ' . $digest,
            'Signature-Input: edge=' . $params,
            'Signature: edge=:' . base64_encode($signature) . ':',
        ];
    }
}
