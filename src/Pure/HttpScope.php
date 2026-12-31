<?php
declare(strict_types=1);

namespace Ember\Pure;

use Ember\Otlp;
use Ember\Protobuf as Pb;
use UnexpectedValueException;

/**
 * One ObservedScope, built in extraction order. Encode fields as we go rather than retaining client values.
 *
 * @internal
 */
final class HttpScope
{
    private const MAX_ITEMS = 512;
    private const MAX_BYTES = 1 << 20; // A long JSON ancestor can be repeated in hundreds of field keys.

    private string $fields = '';
    private string $containers = '';
    private int $fieldCount = 0;
    private int $containerCount = 0;
    /** Places for the format and the size of the body: however many fields there are, how large it is stays known. */
    private int $reserved = 0;
    /** @var array<int,array{string,float}> Numeric query candidates for conditional response size. */
    private array $query = [];

    public function __construct(private readonly Hashes $hash)
    {
    }

    public function bytes(): string
    {
        return $this->fields . $this->containers;
    }

    /**
     * detect::operation::normalized. The method holds no space, so the text separates it from the route again.
     *
     * @return array{string,string} The method and route.
     */
    public function operation(string $method, string $route): array
    {
        $method = self::cut($method, 32);
        $route = self::cut($route, 256 - 1 - mb_strlen($method, 'UTF-8'));
        $parts = preg_split('~([ /])~', "$method $route", -1, PREG_SPLIT_DELIM_CAPTURE);
        if ($parts === false) {
            throw new UnexpectedValueException('Invalid HTTP operation');
        }
        for ($i = 0; $i < count($parts); $i += 2) {
            $placeholder = HttpText::placeholder($parts[$i]);
            if ($placeholder !== null) {
                $this->field('operation.' . intdiv($i, 2), $parts[$i]);
                $parts[$i] = $placeholder;
            }
        }
        $result = HttpText::printable(implode('', $parts));
        if (strlen($result) > 1024) {
            throw new UnexpectedValueException('Oversize HTTP operation');
        }
        return explode(' ', $result, 2);
    }

    private static function cut(string $text, int $max): string
    {
        return strlen($text) > $max && mb_strlen($text, 'UTF-8') > $max ? mb_substr($text, 0, $max, 'UTF-8') . '…' : $text;
    }

    /** @param iterable<string,string> $pairs */
    public function pairs(string $name, iterable $pairs): void
    {
        $counts = [];
        foreach ($pairs as $key => $value) {
            $key = HttpText::name($key);
            self::countKey($counts, $key);
            if ($this->full()) {
                continue;
            }
            $secret = Otlp::secret($key);
            $this->field("$name.$key", $value, $secret);
            if ($name === 'query' && !$secret && count($this->query) < 8 && ($x = HttpText::decimal($value)) !== null) {
                $this->query[] = [$key, $x];
            }
        }
        if ($name === 'query') {
            // Duplicate candidates still consume a slot in the eight-field budget.
            foreach ($this->query as $i => [$key]) {
                if ($counts[$key] !== 1) {
                    unset($this->query[$i]);
                }
            }
        }
        $this->container($name, $counts);
    }

    /** The service's own part, read before those of the client: what a client sends takes no place from it. */
    public function response(string $status, string $size): void
    {
        $this->reserved = 2;
        $this->field('response.status', $status, service: true);
        $this->field('response.size', $size, service: true);
        $this->container('response', ['status' => 1, 'size' => 1]);
    }

    /** The size of a successful response by the numbers in the query, once all parts are read. */
    public function conditionalSizes(string $status, string $size): void
    {
        if ((int) $status < 200 || (int) $status >= 300 || ($number = HttpText::decimal($size)) === null) {
            return;
        }
        foreach ($this->query as [$key, $x]) {
            if ($this->full()) {
                break;
            }
            // detect::context::magnitude: sign times the unbiased binary exponent plus one, at least one.
            $bin = ($x <=> 0) * max(1, (unpack('J', pack('E', abs($x)))[1] >> 52) - 1022);
            $id = $this->hash->value("#condition:$bin", "query.$key");
            $this->field("response#size:$id", $number);
        }
    }

    public function body(int $encoding, string $data, int $size, bool $truncated): void
    {
        $size = max($size, strlen($data));
        if ($data === '') {
            $format = $size > 0 ? 'unreadable' : 'none';
        } elseif ($encoding === 2) {
            $format = $this->json(HttpText::lossy($data)) ? 'json' : ($truncated ? 'truncated' : 'invalid_json');
        } elseif ($encoding === 3) {
            $this->pairs('body', self::form(HttpText::lossy($data)));
            $format = 'form';
        } else {
            $format = $encoding === 4 ? 'multipart' : 'opaque';
        }
        $this->reserved = 0;
        $this->field('body#format', $format, raw: true);
        $this->field('body#size', $size, raw: true);
    }

    /** @return \Generator<string,string> Do not use parse_str: it rewrites names and coalesces duplicates. */
    private static function form(string $data): \Generator
    {
        for ($i = 0, $n = strlen($data); $i < $n; $i = $end + 1) {
            $end = strpos($data, '&', $i);
            if ($end === false) {
                $end = $n;
            }
            if ($end !== $i) {
                $pair = explode('=', substr($data, $i, $end - $i), 2);
                yield HttpText::lossy(urldecode($pair[0])) => HttpText::lossy(urldecode($pair[1] ?? ''));
            }
        }
    }

    private function json(string $text): bool
    {
        // stdClass rejects names starting with NUL. For documents that may have one, prefix every JSON
        // string, skipping escaped quotes. Strip the prefix after decoding, including from scalar strings.
        $prefixed = str_contains($text, '\u0000');
        if ($prefixed) {
            $inside = false;
            $text = preg_replace_callback('/\\\\.|"/s', static function ($match) use (&$inside) {
                if ($match[0] !== '"') {
                    return $match[0];
                }
                $inside = !$inside;
                return $inside ? '"_' : '"';
            }, $text) ?? throw new UnexpectedValueException('Invalid JSON body text');
        }
        try {
            $value = json_decode($text, false, 128, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return false;
        }
        // PHP accepts overflowing numbers as infinities; serde_json rejects the entire document.
        if (preg_match('/[0-9][eE]\+?[0-9]|[0-9]{309}/', $text) && !self::finite($value)) {
            return false;
        }
        $this->jsonValue('body', $value, 0, false, $prefixed);
        return true;
    }

    private static function finite(mixed $value): bool
    {
        if (is_array($value) || is_object($value)) {
            foreach ($value as $item) {
                if (!self::finite($item)) {
                    return false;
                }
            }
        }
        return !is_float($value) || is_finite($value);
    }

    private function jsonValue(string $key, mixed $value, int $depth, bool $secret, bool $prefixed): void
    {
        if ($prefixed && is_string($value)) {
            $value = substr($value, 1);
        }
        if ($this->full()) {
            return;
        }
        $this->field($key, $value, $secret);
        if ($depth >= 12) {
            return;
        }
        if (is_array($value)) {
            $this->field($key . '#len', count($value));
            $element = $key . '[]';
            foreach ($value as $i => $item) {
                if ($i >= 32 || $this->full()) {
                    break;
                }
                $this->jsonValue($element, $item, $depth + 1, $secret, $prefixed);
            }
        } elseif (is_object($value)) {
            $children = get_object_vars($value);
            ksort($children, SORT_STRING); // serde_json::Value's map is ordered by the original UTF-8 keys.
            $counts = [];
            foreach ($children as $name => $item) {
                $name = HttpText::name($prefixed ? substr($name, 1) : (string) $name);
                if (!$this->full()) {
                    $this->jsonValue("$key.$name", $item, $depth + 1, $secret || Otlp::secret($name), $prefixed);
                }
                self::countKey($counts, $name);
            }
            $this->container($key, $counts);
        }
    }

    private static function countKey(array &$counts, string $name): void
    {
        if (isset($counts[$name])) {
            ++$counts[$name];
        } elseif (count($counts) < self::MAX_ITEMS) {
            $counts[$name] = 1;
        }
    }

    private function container(string $key, array $counts): void
    {
        if ($this->containerCount === self::MAX_ITEMS) {
            return;
        }
        ++$this->containerCount;
        $container = Pb::str(1, $key);
        foreach ($counts as $name => $count) {
            $container .= Pb::bytes(2, Pb::str(1, (string) $name) . Pb::uint(2, $count));
        }
        $this->containers .= Pb::bytes(2, $container);
        $this->checkSize();
    }

    /** Whether another field finds no place. */
    private function full(): bool
    {
        return $this->fieldCount + $this->reserved >= self::MAX_ITEMS;
    }

    private function field(string $key, mixed $value, bool $secret = false, bool $service = false, bool $raw = false): void
    {
        if ($this->full()) {
            return;
        }
        ++$this->fieldCount;
        $type = match (true) {
            is_string($value) => 1,
            is_int($value), is_float($value) => 2,
            is_bool($value) => 3,
            $value === null => 4,
            is_object($value) => 5,
            is_array($value) => 6,
        };
        $text = match ($type) {
            1 => $value,
            2 => HttpText::number((float) $value),
            3 => $value ? 'true' : 'false',
            4 => 'null',
            default => null,
        };
        $field = Pb::str(1, $key) . Pb::uint(2, $type) . Pb::uint(3, (int) $secret) . Pb::uint(4, (int) $service);
        if ($text !== null) {
            if (!$secret) {
                $field .= $service || $raw ? Pb::bytes(5, $text) : Pb::str(6, $this->hash->value($key, $text));
            }
            $field .= Pb::uint(7, mb_strlen($text, 'UTF-8')) . Pb::uint(8, HttpText::classes($text));
            if (!$secret) {
                $field .= Pb::str(9, HttpText::shape($text));
                if ($type === 1 && $text !== '') {
                    $grams = '';
                    foreach ($this->hash->trigrams($text) as $bucket) {
                        $grams .= Pb::varint($bucket);
                    }
                    $field .= Pb::bytes(10, $grams);
                }
                $x = $type === 2 ? (float) $value : HttpText::decimal($text);
                if ($x !== null && ($bucket = HttpText::bucket($x)) !== null) {
                    $field .= Pb::bytes(11, $bucket);
                }
            }
        }
        $this->fields .= Pb::bytes(1, $field);
        $this->checkSize();
    }

    private function checkSize(): void
    {
        if (strlen($this->fields) + strlen($this->containers) > self::MAX_BYTES) {
            throw new UnexpectedValueException('Oversize HTTP observation');
        }
    }
}
