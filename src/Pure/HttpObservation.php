<?php
declare(strict_types=1);

namespace Ember\Pure;

use Ember\Client;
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
    private const EVENT = [1 => 2, 2 => 0, 3 => 2, 5 => 0, 6 => 2, 7 => 2, 8 => 0, 9 => 2, 10 => 2, 11 => 2,
        12 => 2, 13 => 2, 17 => 2];
    private const PART = [1 => 2, 2 => 0, 3 => 0, 4 => 2, 5 => 2, 6 => 0, 7 => 0, 8 => 0];
    private const PART_COUNT = 5;

    public function __construct(private readonly Hashes $hash)
    {
    }

    /** Encoded Event to encoded Observation. The sender handles the optional process stamp separately. */
    public function observe(#[\SensitiveParameter] string $event): string
    {
        if (strlen($event) > Client::MAX_SUBMISSION + 16) {
            throw new UnexpectedValueException('Oversize HTTP event');
        }
        $e = self::message($event, self::EVENT, 9);
        $trace = $e[3] ?? '';
        $sampled = $e[5] ?? 0;
        $operation = $e[7] ?? '';
        if (($e[6] ?? '') !== 'http' || !preg_match('/^[A-Z0-9!#$%&\'*+.^_`|~-]+ /', $operation)
            || count($e[9]) !== self::PART_COUNT
            || !self::validId($trace) || !self::validId($e[12] ?? '') || strlen($e[17] ?? '') > 256
            || ($sampled !== 0 && ($sampled !== 1 || $trace === ''))) {
            throw new UnexpectedValueException('Expected an SDK HTTP event');
        }
        foreach ([1, 7, 10, 11, 17] as $tag) {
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
        $operation = $local->operation($operation);
        $local->pairs('path', self::pairs('path', $path));
        $local->pairs('query', self::pairs('query', $query));
        $global->pairs('header', self::pairs('header', $header));
        $local->body($encoding, $body[5] ?? '', $body[7] ?? 0, (bool) $cut);
        $local->response($status, $size);

        $obs = Pb::uint(1, 1) . Pb::str(2, $this->hash->id)
            . $this->identity(3, '#event_id', $e[1] ?? '') . Pb::uint(4, $e[2] ?? 0)
            . Pb::str(5, 'http') . Pb::str(6, $operation) . Pb::uint(7, $unmatched)
            . Pb::str(8, $trace) . Pb::uint(10, $sampled)
            . $this->identity(11, '#request', $e[12] ?? '') . $this->identity(12, '#principal', $e[11] ?? '')
            . $this->identity(13, '#client_address', $e[10] ?? '') . $this->identity(14, '#actor', $e[17] ?? '');
        return $obs . Pb::str(15, (int) $status >= 100 && (int) $status <= 599 ? $status : '')
            . Pb::bytes(16, $global->bytes()) . Pb::bytes(17, $local->bytes())
            . Pb::bytes(18, self::facts((int) $status, (int) $size));
    }

    private static function validId(string $id): bool
    {
        return $id === '' || (preg_match('/^[0-9a-f]{32}$/D', $id) && $id !== '00000000000000000000000000000000');
    }

    private function identity(int $tag, string $domain, string $value): string
    {
        return $value === '' ? '' : Pb::str($tag, $this->hash->value($domain, $value));
    }

    /** Both Event and Part have one repeated message. Even an empty pair takes two bytes. */
    private static function message(string $bytes, array $types, int $repeated): array
    {
        $out = [$repeated => []];
        $limit = $repeated === 9 ? count($types) - 1 + self::PART_COUNT : Client::MAX_SUBMISSION >> 1;
        foreach (Wire::fields($bytes, $limit) as [$tag, $type, $value]) {
            if (($types[$tag] ?? null) !== $type || ($tag !== $repeated && isset($out[$tag]))) {
                throw new UnexpectedValueException('Invalid SDK HTTP message');
            }
            if ($tag === $repeated) {
                $out[$tag][] = $value;
            } else {
                $out[$tag] = $value;
            }
        }
        return $out;
    }

    private static function part(string $name, string $bytes): array
    {
        $part = self::message($bytes, self::PART, 4);
        if (($part[1] ?? '') !== $name || ($part[2] ?? 0) !== (int) ($name === 'header')
            || ($part[8] ?? 0) !== (int) ($name === 'response')) {
            throw new UnexpectedValueException('Invalid HTTP part');
        }
        return $part;
    }

    /** @return \Generator<string,string> Pairs in capture order, including repeated keys. */
    private static function pairs(string $name, string $bytes): \Generator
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
