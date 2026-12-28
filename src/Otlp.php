<?php

namespace Ember;

use Ember\Protobuf as Pb;

/**
 * OTLP protobuf (opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest and what it holds), encoded by
 * hand for {@see Tracer} and {@see OpenTelemetry\SpanExporter}.
 *
 * @internal
 */
final class Otlp
{
    /** Span.flags: sampled, and the parent is known not to be remote (SPAN_FLAGS_CONTEXT_HAS_IS_REMOTE_MASK). */
    public const FLAGS_LOCAL = 0x101;
    /** Span.flags: SPAN_FLAGS_CONTEXT_HAS_IS_REMOTE_MASK | SPAN_FLAGS_CONTEXT_IS_REMOTE_MASK. */
    public const FLAGS_REMOTE = 0x300;

    /**
     * An encoded Span.
     *
     * @param string $traceId 16 bytes
     * @param string $spanId 8 bytes
     * @param string $parentSpanId 8 bytes, or empty for a root
     * @param iterable $attributes key => value ({@see self::value()})
     * @param array<array{string,int,iterable}> $events name, time (Unix ns), attributes
     * @param array<array{string,string,string,iterable,int}> $links trace id, span id, trace state, attributes, flags
     * @param array{int,int,int} $dropped how many attributes, events and links were dropped
     */
    public static function span(string $traceId, string $spanId, string $parentSpanId, string $name, int $kind,
        int $start, int $end, iterable $attributes = [], array $events = [], int $statusCode = 0,
        string $statusMessage = '', int $flags = self::FLAGS_LOCAL, string $traceState = '', array $links = [],
        array $dropped = [0, 0, 0]): string
    {
        if ($kind === Span::KIND_CLIENT && \is_array($attributes)) {
            $system = $attributes['db.system.name'] ?? $attributes['db.system'] ?? null;
            if (\in_array($system, ['postgresql', 'mysql', 'mariadb'], true)) {
                // The agent or worker applies the operator's rules later. Never move an existing SQL value
                // to another key, where a rule for the original key would no longer reach it.
                foreach ($attributes as $key => $value) {
                    if ($key === 'db.query.text' || $key === 'db.statement') {
                        $parsed = \is_string($value) ? Sql::attributes($value, $system) : [];
                        if (isset($parsed['db.query.template']) && !isset($attributes['db.query.template'])) {
                            $attributes[$key] = $parsed['db.query.template'];
                        } else {
                            unset($attributes[$key]);
                        }
                        if (isset($parsed['db.operation.name']) && !isset($attributes['db.operation.name'])
                            && !isset($attributes['db.operation'])) {
                            $attributes['db.operation.name'] = $parsed['db.operation.name'];
                        }
                    } elseif (\strncmp((string) $key, 'db.query.parameter.', 19) === 0) {
                        unset($attributes[$key]);
                    }
                }
            }
        }
        $out = Pb::bytes(1, $traceId) . Pb::bytes(2, $spanId) . Pb::str(3, $traceState)
            . ($parentSpanId === '' ? '' : Pb::bytes(4, $parentSpanId)) . Pb::str(5, $name) . Pb::uint(6, $kind)
            . Pb::fixed64(7, $start) . Pb::fixed64(8, $end) . self::attributes(9, $attributes)
            . Pb::uint(10, $dropped[0]);
        foreach ($events as [$eventName, $time, $eventAttributes]) {
            $out .= Pb::bytes(11, Pb::fixed64(1, $time) . Pb::str(2, $eventName) . self::attributes(3, $eventAttributes));
        }
        $out .= Pb::uint(12, $dropped[1]);
        foreach ($links as [$linkTrace, $linkSpan, $linkState, $linkAttributes, $linkFlags]) {
            $out .= Pb::bytes(13, Pb::bytes(1, $linkTrace) . Pb::bytes(2, $linkSpan) . Pb::str(3, $linkState)
                . self::attributes(4, $linkAttributes) . Pb::fixed32(6, $linkFlags));
        }
        $out .= Pb::uint(14, $dropped[2]);
        if ($statusCode !== 0 || $statusMessage !== '') {
            $out .= Pb::bytes(15, Pb::str(2, $statusMessage) . Pb::uint(3, $statusCode));
        }
        return $out . Pb::fixed32(16, $flags);
    }

    /** An encoded Resource. */
    public static function resource(iterable $attributes, int $dropped = 0): string
    {
        return self::attributes(1, $attributes) . Pb::uint(2, $dropped);
    }

    /** An encoded InstrumentationScope. */
    public static function scope(string $name, string $version = '', iterable $attributes = []): string
    {
        return Pb::str(1, $name) . Pb::str(2, $version) . self::attributes(3, $attributes);
    }

    /**
     * Encoded ExportTraceServiceRequests of $groups, each at most $max bytes: the spans in order, split between
     * requests by span, each request repeating the resource and scope of its spans. A span that does not fit
     * alone is left out.
     *
     * @param array<array{string,string,string[],string,string}> $groups encoded resource, encoded scope, encoded
     *        spans, resource schema URL, scope schema URL
     * @return array{string[],int} the requests, and how many spans were left out
     */
    public static function requests(array $groups, int $max): array
    {
        $requests = [];
        $left = 0;
        $current = '';
        foreach ($groups as $group) {
            [$resource, $scope, $spans] = $group;
            $resourceUrl = $group[3] ?? '';
            $scopeUrl = $group[4] ?? '';
            // a ResourceSpans holding one ScopeSpans: field tag and a length of at most 3 bytes per message, as
            // everything is shorter than 2^21 bytes
            $head = 8 + \strlen(Pb::bytes(1, $resource)) + \strlen(Pb::bytes(1, $scope))
                + \strlen(Pb::str(3, $resourceUrl)) + \strlen(Pb::str(3, $scopeUrl));
            $batch = [];
            $size = $head;
            foreach ($spans as $span) {
                $add = 4 + \strlen($span);
                if ($head + $add > $max) {
                    $left++;
                    continue;
                }
                if (\strlen($current) + $size + $add > $max) {
                    if ($batch) {
                        $current .= self::resourceSpans($resource, $scope, $batch, $resourceUrl, $scopeUrl);
                        $batch = [];
                        $size = $head;
                    }
                    if ($current !== '') {
                        $requests[] = $current;
                        $current = '';
                    }
                }
                $batch[] = $span;
                $size += $add;
            }
            if ($batch) {
                $current .= self::resourceSpans($resource, $scope, $batch, $resourceUrl, $scopeUrl);
            }
        }
        if ($current !== '') {
            $requests[] = $current;
        }
        return [$requests, $left];
    }

    private static function resourceSpans(string $resource, string $scope, array $spans, string $resourceUrl,
        string $scopeUrl): string
    {
        $scopeSpans = Pb::bytes(1, $scope);
        foreach ($spans as $span) {
            $scopeSpans .= Pb::bytes(2, $span);
        }
        $scopeSpans .= Pb::str(3, $scopeUrl);
        return Pb::bytes(1, Pb::bytes(1, $resource) . Pb::bytes(2, $scopeSpans) . Pb::str(3, $resourceUrl));
    }

    /** Repeated KeyValue field $field of key => value pairs. */
    public static function attributes(int $field, iterable $attributes): string
    {
        $out = '';
        foreach ($attributes as $key => $value) {
            $out .= Pb::bytes($field, Pb::str(1, (string) $key) . Pb::bytes(2, self::value($value)));
        }
        return $out;
    }

    /** Whether a field's name makes its value secret (docs/contract.md, "Events"). */
    public static function secret(string $name): bool
    {
        $lower = static function (string $s): string {
            return \strtr($s, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
        };
        if (\preg_match('/pass|pwd|secret|token|api[_-]?key|authorization|cookie|session|credential|signature|jwt|csrf|xsrf'
            . '|cvv|x[_-]auth|(?:private|access|signing|encryption)[_-]?key/', $lower($name))) {
            return true;
        }
        // Names that ordinary words contain (`footprint`, `design`) count as whole words only, `otpCode` included.
        foreach (\preg_split('/[^A-Za-z]+|(?<=[a-z])(?=[A-Z])/', $name) as $word) {
            if (\in_array($lower($word), ['otp', 'totp', 'cvc', 'sig'], true)) {
                return true;
            }
        }
        return false;
    }

    /**
     * An encoded AnyValue: a string, bool, int, float, a list (ArrayValue), or an array with string keys
     * (KeyValueList); anything else as its string form. A oneof member is written even when it holds its default.
     * Agents and extensions before runtime 0.6 miss secret names in maps inside lists, so every map leaves here
     * without its secrets.
     */
    public static function value($v): string
    {
        if (\is_string($v)) {
            return Pb::bytes(1, Pb::utf8($v));
        }
        if (\is_bool($v)) {
            return "\x10" . ($v ? "\x01" : "\x00");
        }
        if (\is_int($v)) {
            return "\x18" . Pb::varint($v);
        }
        if (\is_float($v)) {
            return Pb::double(4, $v);
        }
        if (\is_array($v)) {
            $values = '';
            if (\array_filter(\array_keys($v), 'is_string')) {
                foreach ($v as $key => $item) {
                    $item = self::secret((string) $key) ? '[redacted]' : $item;
                    $values .= Pb::bytes(1, Pb::str(1, (string) $key) . Pb::bytes(2, self::value($item)));
                }
                return Pb::bytes(6, $values);
            }
            foreach ($v as $item) {
                $values .= Pb::bytes(1, self::value($item));
            }
            return Pb::bytes(5, $values);
        }
        return Pb::bytes(1, Pb::utf8(\is_scalar($v) || (\is_object($v) && \method_exists($v, '__toString'))
            ? (string) $v : \gettype($v)));
    }
}
