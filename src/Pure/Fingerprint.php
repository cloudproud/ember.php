<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Http;
use Ember\Protobuf as Pb;
use UnexpectedValueException;

/** @internal detect::fingerprint: what a client's software shows of itself, as readable keys with hashed values. */
final class Fingerprint
{
    /** Attributes of a SERVER span that name a pair by the rest of their key. */
    public const ATTRIBUTE = 'ember.fingerprint.';
    private const USER_AGENT = 'http.user_agent';

    /**
     * The pairs that count as ClientTrait messages in field $field, by key. A pair that is malformed, empty or redacted says
     * nothing, and so does a key with two values. The only one of $agents counts when no pair names a user agent.
     *
     * @param list<array{string,string}> $pairs
     * @param list<string> $agents
     */
    public static function encode(int $field, array $pairs, array $agents, Hashes $hash): string
    {
        $values = [];
        foreach ($pairs as [$key, $value]) {
            if (!preg_match('//u', $value)) {
                throw new UnexpectedValueException('Invalid fingerprint value');
            }
            if ($key !== 'caller' && preg_match('/^[a-z0-9._-]{1,64}$/D', $key)) {
                $values[$key] = ($values[$key] ?? $value) === $value ? $value : '';
            }
        }
        if (count($agents) === 1) {
            $values[self::USER_AGENT] ??= $agents[0];
        }
        ksort($values, SORT_STRING);
        $out = '';
        $left = Http::TRAITS;
        foreach ($values as $key => $value) {
            if ($value !== '' && strlen($value) <= Http::TRAIT_LIMIT && $value !== Redaction::REDACTED && $left-- > 0) {
                $out .= Pb::bytes($field, Pb::str(1, (string) $key) . Pb::str(2, $hash->value("#fingerprint.$key", $value)));
            }
        }
        return $out;
    }
}
