<?php
declare(strict_types=1);

namespace Ember\Pure;

use Ember\Client;
use Ember\Http;
use Ember\Protobuf as Pb;
use UnexpectedValueException;

/**
 * The producer side of detect::observe for the five parts emitted by Http::submission. Only the two
 * decimal measurements checked here may enter a service field; never trust a part's origin on its own.
 *
 * @internal
 */
final class HttpObservation
{
    private const EVENT = [1 => 2, 2 => 0, 3 => 2, 5 => 0, 6 => 2, 8 => 0, 9 => 2, 10 => 2, 11 => 2, 12 => 2,
        13 => 2, 17 => 2, 19 => 2, 20 => 2, 21 => 2, 22 => 0];
    private const PART = [1 => 2, 2 => 0, 3 => 0, 4 => 2, 5 => 2, 6 => 0, 7 => 0, 8 => 0];
    private const PART_COUNT = 5;
    private const OPERATION = ['method', 'route'];
    private const MAX_DURATION = 86_400_000_000; // A request that took longer than a day has no known duration.

    public function __construct(private readonly Hashes $hash)
    {
    }

    /**
     * An event an SDK before 0.9.0 queued, whose operation is the text `METHOD ROUTE` in field 7, with its pairs
     * instead (detect::operation::from_text).
     */
    public static function upgrade(#[\SensitiveParameter] string $event, string $text): string
    {
        $operation = explode(' ', $text, 2);
        if (count($operation) !== 2) {
            throw new UnexpectedValueException('Invalid HTTP operation');
        }
        $out = self::without($event, 7);
        // A target without a path (`GET http://shop.test`) is the root.
        return $out . Pb::pair(19, 'method', $operation[0]) . Pb::pair(19, 'route', $operation[1] === '' ? '/' : $operation[1]);
    }

    /** The event without its field $field. */
    public static function without(#[\SensitiveParameter] string $event, int $field): string
    {
        $out = '';
        foreach (Wire::fields($event) as [$tag, $type, $value]) {
            if ($tag !== $field) {
                $out .= match ($type) {
                    0 => Pb::uint($tag, $value),
                    2 => Pb::bytes($tag, $value),
                    default => throw new UnexpectedValueException('Invalid SDK HTTP message'),
                };
            }
        }
        return $out;
    }

    /** Encoded Event to encoded Observation. The sender handles the optional process stamp separately. */
    public function observe(#[\SensitiveParameter] string $event): string
    {
        $e = self::message($event, self::EVENT, [9 => self::PART_COUNT, 19 => count(self::OPERATION), 21 => Http::TRAITS]);
        $trace = $e[3] ?? '';
        $parent = $e[20] ?? '';
        $sampled = $e[5] ?? 0;
        $operation = self::operation($e[19]);
        if (($e[6] ?? '') !== 'http' || count($e[9]) !== self::PART_COUNT
            || !self::validId($trace) || !self::validId($e[12] ?? '') || !self::validId($parent, 16)
            || ($parent !== '' && $trace === '') || strlen($e[17] ?? '') > 256
            || ($sampled !== 0 && ($sampled !== 1 || $trace === ''))) {
            throw new UnexpectedValueException('Expected an SDK HTTP event');
        }
        foreach ([1, 10, 11, 17] as $tag) {
            if (isset($e[$tag]) && !preg_match('//u', $e[$tag])) {
                throw new UnexpectedValueException('Invalid HTTP event string');
            }
        }

        [$path, $query, $header, $body, $response] = $e[9];
        ['status' => $status, 'size' => $size] = iterator_to_array(self::pairs('response', $response));
        $unmatched = $e[8] ?? 0;
        if ($unmatched !== 0 && ($unmatched !== 1 || ($status !== '404' && $status !== '405'))) {
            throw new UnexpectedValueException('Invalid router miss');
        }
        $body = self::part('body', $body);
        $encoding = $body[3] ?? 0;
        $cut = $body[6] ?? 0;
        if (!in_array($encoding, [0, 2, 3, 4], true) || $body[4] || ($body[7] ?? 0) < 0 || ($cut !== 0 && $cut !== 1)) {
            throw new UnexpectedValueException('Invalid HTTP body');
        }

        $local = new HttpScope($this->hash);
        $global = new HttpScope($this->hash);
        [$method, $route] = $local->operation(...$operation);
        $local->response($status, $size);
        $local->pairs('path', self::pairs('path', $path));
        $local->pairs('query', self::pairs('query', $query));
        $agents = [];
        $global->pairs('header', self::pairs('header', $header, $agents));
        $local->body($encoding, $body[5] ?? '', $body[7] ?? 0, (bool) $cut);
        $local->conditionalSizes($status, $size);

        $obs = Pb::uint(1, 2) . Pb::str(2, $this->hash->id)
            . $this->identity(3, '#event_id', $e[1] ?? '') . Pb::uint(4, $e[2] ?? 0)
            . Pb::str(5, 'http') . Pb::uint(7, $unmatched)
            . Pb::str(8, $trace) . Pb::uint(10, $sampled)
            . $this->identity(11, '#request', $e[12] ?? '') . $this->identity(12, '#principal', $e[11] ?? '')
            . $this->identity(13, '#client_address', $e[10] ?? '') . $this->identity(14, '#actor', $e[17] ?? '');
        $traits = [];
        foreach ($e[21] as $pair) {
            $kv = Wire::one($pair, [1 => 2, 2 => 2]);
            $traits[] = [$kv[1] ?? '', $kv[2] ?? ''];
        }
        $duration = $e[22] ?? 0;
        return $obs . Pb::str(15, (int) $status >= 100 && (int) $status <= 599 ? $status : '')
            . Pb::bytes(16, $global->bytes()) . Pb::bytes(17, $local->bytes())
            . Pb::bytes(18, self::facts((int) $status, (int) $size))
            . Pb::pair(20, 'method', $method) . Pb::pair(20, 'route', $route) . Pb::str(21, $parent)
            . Fingerprint::encode(22, $traits, $agents, $this->hash)
            . Pb::uint(23, $duration > 0 && $duration <= self::MAX_DURATION ? $duration : 0);
    }

    /** @return array{string,string} The method and route. */
    private static function operation(array $pairs): array
    {
        $out = [];
        foreach ($pairs as $i => $pair) {
            $kv = Wire::one($pair, [1 => 2, 2 => 2]);
            if (($kv[1] ?? '') !== (self::OPERATION[$i] ?? null)) {
                throw new UnexpectedValueException('Expected a method and route');
            }
            $out[] = $kv[2] ?? '';
        }
        if (count($out) !== 2 || !preg_match('/^[A-Z0-9!#$%&\'*+.^_`|~-]+$/D', $out[0]) || $out[1] === ''
            || !preg_match('//u', $out[1])) {
            throw new UnexpectedValueException('Invalid HTTP operation');
        }
        return $out;
    }

    private static function validId(string $id, int $length = 32): bool
    {
        return $id === '' || (strlen($id) === $length && strspn($id, '0123456789abcdef') === $length && trim($id, '0') !== '');
    }

    private function identity(int $tag, string $domain, string $value): string
    {
        return $value === '' ? '' : Pb::str($tag, $this->hash->value($domain, $value));
    }

    /** @param array<int,int> $repeated How often each repeated message may occur. */
    private static function message(string $bytes, array $types, array $repeated): array
    {
        $out = array_fill_keys(array_keys($repeated), []);
        $limit = count($types) - count($repeated) + array_sum($repeated);
        foreach (Wire::fields($bytes, $limit) as [$tag, $type, $value]) {
            if (($types[$tag] ?? null) !== $type || (!isset($repeated[$tag]) && isset($out[$tag]))) {
                throw new UnexpectedValueException('Invalid SDK HTTP message');
            }
            if (isset($repeated[$tag])) {
                $out[$tag][] = $value;
            } else {
                $out[$tag] = $value;
            }
        }
        return $out;
    }

    private static function part(string $name, string $bytes): array
    {
        // Even an empty pair takes two bytes.
        $part = self::message($bytes, self::PART, [4 => Client::MAX_SUBMISSION >> 1]);
        if (($part[1] ?? '') !== $name || ($part[2] ?? 0) !== (int) ($name === 'header')
            || ($part[8] ?? 0) !== (int) ($name === 'response')) {
            throw new UnexpectedValueException('Invalid HTTP part');
        }
        return $part;
    }

    /**
     * @param list<string> $agents gets the user agents among the headers
     * @return \Generator<string,string> Pairs in capture order, including repeated keys.
     */
    private static function pairs(string $name, string $bytes, array &$agents = []): \Generator
    {
        $part = self::part($name, $bytes);
        if (($part[3] ?? 0) !== 1 || ($part[6] ?? 0) !== 0 || ($part[7] ?? 0) !== 0 || ($part[5] ?? '') !== '') {
            throw new UnexpectedValueException('Invalid HTTP pairs');
        }
        $pairs = $part[4];
        if (($name === 'path' && count($pairs) !== 1) || ($name === 'response' && count($pairs) !== 2)) {
            throw new UnexpectedValueException('Incomplete HTTP exchange');
        }
        foreach ($pairs as $i => $pair) {
            $kv = Wire::one($pair, [1 => 2, 2 => 2]);
            $key = $kv[1] ?? '';
            $value = $kv[2] ?? '';
            if (!preg_match('//u', $key) || !preg_match('//u', $value) || ($name === 'path' && $key !== 'uri')
                || ($name === 'header' && ($key === '' || preg_match('/[A-Z_]/', $key)))) {
                throw new UnexpectedValueException('Invalid HTTP pair');
            }
            if ($name === 'response' || ($name === 'header' && ($key === 'authorization' || $key === 'cookie'))) {
                if (($name === 'response' && $key !== ($i === 0 ? 'status' : 'size'))
                    || (int) $value < 0 || (string) (int) $value !== $value) {
                    throw new UnexpectedValueException('Invalid HTTP measurement');
                }
            }
            if ($name === 'header' && $key === 'user-agent') {
                $agents[] = $value;
            }
            yield $key => $value;
        }
    }

    private static function facts(int $status, int $size): string
    {
        $success = $status >= 200 && $status < 300;
        $reason = match (true) {
            $status >= 500 && $status <= 599 => 6, // server error
            $success && $size >= (8 << 20) => 7, // large response
            default => 0,
        };
        $outcome = match (true) {
            $success || $status === 101 => 1,
            $reason === 6 => 2,
            $status === 401 || $status === 403 => 3,
            default => 0,
        };
        return Pb::uint(1, $reason) . Pb::uint(2, $outcome) . Pb::uint(3, $reason ? 2 : 0);
    }
}
