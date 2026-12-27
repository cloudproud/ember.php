<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Client;
use Ember\Otlp;
use Ember\Protobuf as Pb;
use Generator;
use UnexpectedValueException;

/**
 * Split a local TraceExport as edge/core does, redacting each span as detect::otlp::redact does.
 * @internal
 */
final class Traces
{
    private const MAX_SPANS = 4096;
    private const MAX_EXPANDED = 32 << 20;
    private const MAX_ITEM = 512 << 10;
    private const MAX_ITEMS = 128; // Per attribute, event or link list.
    private const READABLE = [
        '#span.' => ['ember.job', 'http.route', 'http.request.method', 'http.method', 'db.system.name', 'db.system',
            'db.operation.name', 'db.operation', 'rpc.system.name', 'rpc.system'],
        '#resource.' => ['service.name'],
    ];
    private const PEER = ['server.address', 'server.port', 'net.peer.name', 'net.peer.port', 'url.scheme',
        'db.system.name', 'db.system', 'db.namespace', 'db.name'];

    public function __construct(private readonly Hashes $hash, private readonly Redaction $redaction = new Redaction())
    {
    }

    /** @return Generator<int, array{string, string, string}> RedactedSpan without resource, RedactedResource,
     *         and the single-span ResourceSpans to seal, without its secrets. Discard the export on failure.
     */
    public function split(string $otlp, string $request): Generator
    {
        if (\strlen($otlp) > Client::MAX_SUBMISSION || ($request !== '' &&
            (!\preg_match('/^[0-9a-f]{32}$/D', $request) || $request === '00000000000000000000000000000000'))) {
            throw new UnexpectedValueException('Invalid trace export');
        }
        $requestField = $this->optional(19, '#request', $request);
        $count = $size = 0;
        foreach (Wire::fields($otlp) as [$tag, $wire, $group]) {
            if ($tag !== 1) {
                continue;
            }
            if ($wire !== 2) {
                throw new UnexpectedValueException('Invalid OTLP resource spans');
            }
            // Either context may follow the spans. Keep the original submessages, including presence of empties.
            $rs = self::message($group, [1 => 2, 2 => 'list', 3 => 'text']);
            $context = $this->redaction->resource($rs[1] ?? '');
            $resource = $this->resource($context);
            $head = isset($rs[1]) ? Pb::bytes(1, $this->redaction->resource($context, true)) : '';
            $tail = Pb::str(3, $rs[3] ?? '');
            foreach ($rs[2] ?? [] as $scopeSpans) {
                $ss = self::message($scopeSpans, [1 => 2, 2 => 'list', 3 => 'text']);
                $context = $this->redaction->scope($ss[1] ?? '');
                $scope = self::message($context, [1 => 'text', 2 => 'text', 3 => 'list', 4 => 0]);
                foreach ($scope[3] ?? [] as $item) {
                    OtlpValue::attribute($item);
                }
                $before = isset($ss[1]) ? Pb::bytes(1, $this->redaction->scope($context, true)) : '';
                $after = Pb::str(3, $ss[3] ?? '');
                foreach ($ss[2] ?? [] as $span) {
                    if (++$count > self::MAX_SPANS) {
                        throw new UnexpectedValueException('Too many OTLP spans');
                    }
                    $span = $this->redaction->span($span);
                    $context = \strlen($head) + \strlen($before) + \strlen($span) + \strlen($after) + \strlen($tail)
                        + \strlen($resource);
                    $redacted = $this->span($span, $requestField, self::MAX_ITEM - $context);
                    $raw = $head . Pb::bytes(2, $before . Pb::bytes(2, $this->redaction->span($span, true)) . $after)
                        . $tail;
                    $size += $context + \strlen($redacted);
                    if ($size > self::MAX_EXPANDED) {
                        throw new UnexpectedValueException('Trace export expansion limit exceeded');
                    }
                    yield [$redacted, $resource, $raw];
                }
            }
        }
        if ($count === 0) {
            throw new UnexpectedValueException('Empty trace export');
        }
    }

    /** Known singular fields by wire type (0 for uint32), UTF-8 text and bounded repeated messages or strings. */
    private static function message(string $bytes, array $types): array
    {
        $out = [];
        foreach (Wire::fields($bytes, self::MAX_SPANS + \count($types)) as [$tag, $wire, $value]) {
            if (!isset($types[$tag])) {
                continue;
            }
            $type = $types[$tag];
            if ($wire !== (\is_int($type) ? $type : 2) || ($type === 0 && ($value < 0 || $value > 0xffffffff))
                || (($type === 'text' || $type === 'strings') && !\preg_match('//u', $value))) {
                throw new UnexpectedValueException('Invalid OTLP field');
            }
            if ($type === 'list' || $type === 'strings') {
                $out[$tag][] = $value;
            } elseif (isset($out[$tag])) {
                throw new UnexpectedValueException('Repeated singular OTLP field');
            } else {
                $out[$tag] = $value;
            }
        }
        return $out;
    }

    private function resource(string $bytes): string
    {
        $resource = self::message($bytes, [1 => 'list', 2 => 0, 3 => 'list']);
        foreach ($resource[3] ?? [] as $entity) {
            self::message($entity, [1 => 'text', 2 => 'text', 3 => 'strings', 4 => 'strings']);
        }
        return $this->attributes($resource[1] ?? [], '#resource.', 1)[0];
    }

    private static function ids(array $fields): void
    {
        $trace = $fields[1] ?? '';
        $span = $fields[2] ?? '';
        if (\strlen($trace) !== 16 || \strspn($trace, "\0") === 16 || \strlen($span) !== 8 || \strspn($span, "\0") === 8) {
            throw new UnexpectedValueException('Invalid OTLP trace or span ID');
        }
    }

    private function optional(int $field, string $domain, string $text): string
    {
        return $text === '' ? '' : Pb::bytes($field, $this->hash->value($domain, $text));
    }

    private function span(string $bytes, string $requestField, int $budget): string
    {
        $s = self::message($bytes, [1 => 2, 2 => 2, 3 => 'text', 4 => 2, 5 => 'text', 6 => 0, 7 => 1, 8 => 1,
            9 => 'list', 10 => 0, 11 => 'list', 12 => 0, 13 => 'list', 14 => 0, 15 => 2, 16 => 5, 17 => 'text']);
        self::ids($s);
        $parent = $s[4] ?? '';
        $name = $s[5] ?? '';
        $kind = $s[6] ?? 0;
        $status = self::message($s[15] ?? '', [2 => 'text', 3 => 0]);
        if (($parent !== '' && \strlen($parent) !== 8) || $kind > 5 || ($status[3] ?? 0) > 2
            || ($s[7] ?? 0) < 0 || ($s[8] ?? 0) < 0) {
            throw new UnexpectedValueException('Invalid OTLP span');
        }
        [$attributes, $dropped, $peer, $traits, $agents] = $this->attributes($s[9] ?? [], '#span.', 15, $kind);
        $out = Pb::uint(1, 1) . Pb::bytes(2, $this->hash->id) . Pb::bytes(3, $s[1]) . Pb::bytes(4, $s[2])
            . ($parent === '' ? '' : Pb::bytes(5, $parent)) . Pb::uint(6, $s[16] ?? 0) . Pb::uint(7, $kind)
            . Pb::fixed64(8, $s[7] ?? 0) . Pb::fixed64(9, $s[8] ?? 0) . Pb::uint(10, $status[3] ?? 0)
            . $this->optional(11, '#status', $status[2] ?? '') . Pb::bytes(12, $this->hash->value('#otel', $name))
            . Pb::uint(13, (int) \preg_match('/^[ -~]{1,128}$/D', $name))
            . $this->optional(14, '#tracestate', $s[3] ?? '') . $attributes;

        foreach ($s[11] ?? [] as $i => $item) {
            $event = self::message($item, [1 => 1, 2 => 'text', 3 => 'list', 4 => 0]);
            [$attrs, $cut] = $this->attributes($event[3] ?? [], '#event.', $i < self::MAX_ITEMS ? 3 : 0);
            if ($i < self::MAX_ITEMS) {
                $out .= Pb::bytes(16, Pb::fixed64(1, $event[1] ?? 0)
                    . Pb::bytes(2, $this->hash->value('#event', $event[2] ?? '')) . $attrs
                    . Pb::uint(4, \min(0xffffffff, ($event[4] ?? 0) + $cut)));
                self::checkSize($out, $budget);
            }
        }
        foreach ($s[13] ?? [] as $i => $item) {
            $link = self::message($item, [1 => 2, 2 => 2, 3 => 'text', 4 => 'list', 5 => 0, 6 => 5]);
            self::ids($link);
            [$attrs, $cut] = $this->attributes($link[4] ?? [], '#link.', $i < self::MAX_ITEMS ? 5 : 0);
            if ($i < self::MAX_ITEMS) {
                $out .= Pb::bytes(17, Pb::bytes(1, $link[1]) . Pb::bytes(2, $link[2]) . Pb::uint(3, $link[6] ?? 0)
                    . $this->optional(4, '#tracestate', $link[3] ?? '') . $attrs
                    . Pb::uint(6, \min(0xffffffff, ($link[5] ?? 0) + $cut)));
                self::checkSize($out, $budget);
            }
        }
        $out .= $requestField . Pb::uint(20, \min(0xffffffff, ($s[10] ?? 0) + $dropped))
            . Pb::uint(21, \min(0xffffffff, ($s[12] ?? 0) + \max(0, \count($s[11] ?? []) - self::MAX_ITEMS)))
            . Pb::uint(22, \min(0xffffffff, ($s[14] ?? 0) + \max(0, \count($s[13] ?? []) - self::MAX_ITEMS)));
        if ($peer) {
            $out .= $this->peer($peer);
        }
        if ($kind === 1) {
            $out .= Pb::str(25, self::readableName($name));
        }
        $out .= Fingerprint::encode(29, $traits, $agents, $this->hash);
        self::checkSize($out, $budget);
        return $out;
    }

    private static function checkSize(string $span, int $budget): void
    {
        if (\strlen($span) > $budget) {
            throw new UnexpectedValueException('Span expansion limit exceeded');
        }
    }

    /** detect::otlp::readable_name: identifier-like words become placeholders; empty when the name is not readable. */
    private static function readableName(string $name): string
    {
        $valid = static fn (string $s): bool => \preg_match('~^[A-Za-z0-9_./{}:*$[\]() -]{1,128}$~D', $s)
            && !\str_contains($s, '://');
        if (!$valid($name)) {
            return '';
        }
        $name = \preg_replace_callback('/[A-Za-z0-9_-]+/', static fn (array $m): string => HttpText::name($m[0]), $name);
        return $valid($name) ? $name : '';
    }

    private static function selector(string $domain, string $key, string $text): bool
    {
        return \strlen($text) <= 256 && !\str_contains($text, "\0")
            && \in_array($key, self::READABLE[$domain] ?? [], true);
    }

    /** detect::otlp::readable: structure that names what a trace is, which no redaction rule removes. */
    public static function readable(string $domain, ?int $kind, string $key, string $text): bool
    {
        return self::selector($domain, $key, $text) || self::measurement($kind, $key, $text);
    }

    /** detect::otlp::measurement: response values in a closed set or range, so no client text passes under their key. */
    private static function measurement(?int $kind, string $key, string $text): bool
    {
        return $kind !== null && match ($key) {
            'http.response.status_code', 'http.status_code' => (bool) \preg_match('/^[1-5][0-9]{2}$/D', $text),
            'http.response.body.size' => $kind === 2 && \preg_match('/^(?:0|[1-9][0-9]{0,14})$/D', $text),
            'url.scheme' => \in_array($text, ['http', 'https', 'ws', 'wss'], true),
            'network.protocol.version' => \in_array($text, ['1.0', '1.1', '2', '2.0', '3', '3.0'], true),
            default => false,
        };
    }

    /** Fields 3-8 of a RedactedAttribute that is not readable: its hash and traits; of a secret, type and length only. */
    private function hidden(string $domain, string $key, ?array $value): string
    {
        $text = $number = null;
        switch ($value ? \array_key_first($value) : null) {
            case null:
                $type = 4;
                break;
            case 1:
                $type = 1;
                $text = $value[1];
                $number = HttpText::decimal($text);
                break;
            case 2:
                $type = 3;
                $text = $value[2] ? 'true' : 'false';
                break;
            case 3:
                $type = 2;
                $text = (string) $value[3];
                $number = (float) $value[3];
                break;
            case 4:
                $type = 2;
                $number = \unpack('e', \pack('P', $value[4]))[1];
                $text = match (true) {
                    \is_finite($number) => HttpText::number($number),
                    \is_nan($number) => 'NaN',
                    default => $number < 0 ? '-inf' : 'inf',
                };
                break;
            case 5:
                $type = 6;
                break;
            case 6:
                $type = 5;
                break;
            default: // bytes and string table references have no type
                $type = 0;
        }
        $traits = Pb::uint(4, $type);
        $length = Pb::uint(6, $text === null ? 0 : \mb_strlen($text, 'UTF-8'));
        if (Otlp::secret($key)) {
            return $traits . Pb::uint(5, 1) . $length;
        }
        $bucket = $number === null ? null : HttpText::bucket($number);
        return Pb::bytes(3, $this->hash->value($domain . $key, OtlpValue::text($value))) . $traits . $length
            . Pb::str(7, HttpText::shape($text ?? '')) . ($bucket === null ? '' : Pb::bytes(8, $bucket));
    }

    /**
     * @param ?int $kind the span's kind for span attributes, null for those of events, links and resources
     * @return array{string, int, array, list<array{string,string}>, list<string>} encoded attributes (field 0: validate
     *         only), dropped, CLIENT selectors, a SERVER span's fingerprint pairs and user agents
     */
    private function attributes(array $items, string $domain, int $field, ?int $kind = null): array
    {
        $out = '';
        $kept = 0;
        $peer = $traits = $agents = [];
        foreach ($items as $item) {
            [$key, $value] = OtlpValue::attribute($item);
            // Graph identities and fingerprints use the full list, including attributes beyond the cap. A repeated key is
            // absent.
            if ($kind === 3 && \in_array($key, self::PEER, true)) {
                $peer[$key] = \array_key_exists($key, $peer) ? null : $value;
            } elseif ($kind === 2 && isset($value[1])) {
                if ($key === 'user_agent.original') {
                    $agents[] = $value[1];
                } elseif (\str_starts_with($key, Fingerprint::ATTRIBUTE)) {
                    $traits[] = [\substr($key, \strlen(Fingerprint::ATTRIBUTE)), $value[1]];
                }
            }
            if (!$field || $kept === self::MAX_ITEMS || \strlen($key) > 256) {
                continue;
            }
            ++$kept;
            $string = $value[1] ?? null;
            $text = $string ?? (isset($value[3]) ? (string) $value[3] : null);
            $shown = ($string !== null && self::selector($domain, $key, $string))
                || ($text !== null && self::measurement($kind, $key, $text));
            // Field 2 is an optional string: presence matters even when empty.
            $out .= Pb::bytes($field, Pb::str(1, $key)
                . ($shown ? Pb::bytes(2, $text) : $this->hidden($domain, $key, $value)));
        }
        return [$out, \count($items) - $kept, $peer, $traits, $agents];
    }

    private function peer(array $attrs): string
    {
        $text = static function (string $key) use ($attrs): ?string {
            $s = $attrs[$key][1] ?? '';
            return $s === '' ? null : $s;
        };
        $system = $text('db.system.name') ?? $text('db.system');
        $host = $text('server.address');
        $port = $attrs[$host !== null ? 'server.port' : 'net.peer.port'] ?? null;
        $address = self::address($host ?? $text('net.peer.name'), $port, $system, $text('url.scheme'));
        $database = $text('db.namespace');
        if ($database !== null && $system === 'postgresql') {
            $database = \substr($database, 0, \strcspn($database, '|'));
        }
        $database ??= $text('db.name') ?? '';
        if (\strlen($database) > 256 || \preg_match('/\p{Cc}/u', $database)) {
            $database = '';
        }
        return $this->optional(23, '#server', $address ?? '') . $this->optional(24, '#database', $database);
    }

    private static function address(?string $host, ?array $value, ?string $system, ?string $scheme): ?string
    {
        if ($host === null || \str_starts_with($host, 'unix:')) {
            return null;
        }
        if ($value) {
            $port = $value[3] ?? (\preg_match('/^[0-9]+$/D', $value[1] ?? '') ? (int) $value[1] : 0);
            if ($port < 1 || $port > 65535) {
                return null;
            }
        } else {
            $port = match ($system) {
                'mysql', 'mariadb' => 3306,
                'postgresql' => 5432,
                null => match ($scheme) { 'http' => 80, 'https' => 443, default => null },
                default => null,
            };
        }
        if ($host[0] === '/') {
            return match ($system) {
                'postgresql' => Server::normalize('unix:' . \rtrim($host, '/') . '/.s.PGSQL.' . $port),
                'mysql', 'mariadb' => Server::normalize('unix:' . $host),
                default => null,
            };
        }
        if (\str_contains($host, ':') && $host[0] !== '[') {
            $host = '[' . $host . ']';
        }
        return $port === null ? null : Server::normalize($host . ':' . $port);
    }
}
