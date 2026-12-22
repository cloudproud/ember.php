<?php

namespace Ember;

/**
 * A minimal OpenTelemetry-style tracer: its ended spans go to Ember as OTLP in `Submission.traces`
 * (docs/contract.md, "Sensor submissions"), one instrumentation scope per tracer. A root span's trace ID is the
 * request's private Ember trace ID ({@see Client::requestId()}), so the spans join the request's events; without
 * one, each root starts a fresh trace. In an HTTP request the root is one SERVER span: the first the service starts,
 * else one the client opens with the request's method and route. Outside HTTP a root with the attribute `ember.job`,
 * the static name of a job, heads the spans started until it ends. Get a tracer with {@see Client::tracer()}.
 */
final class Tracer
{
    /** Ended spans a tracer holds before it exports them without waiting for the request's end. */
    private const PENDING = 512;

    /** @var array{int,int}|null Unix nanoseconds and hrtime at the first reading */
    private static $clock;

    /** @var Client */
    private $client;
    /** @var string the encoded InstrumentationScope */
    private $scope;
    /** @var string[] encoded spans, ended and not yet exported */
    private $pending = [];

    /** @internal {@see Client::tracer()} */
    public function __construct(Client $client, string $name, string $version)
    {
        $this->client = $client;
        $this->scope = Otlp::scope($name, $version);
    }

    /** Now, in Unix nanoseconds: the wall clock at the first reading, advanced by the monotonic clock. */
    public static function now(): int
    {
        if (self::$clock === null) {
            [$usec, $sec] = \explode(' ', \microtime());
            self::$clock = [(int) $sec * 1000000000 + (int) \round((float) $usec * 1e9), \hrtime(true)];
        }
        return self::$clock[0] + (\hrtime(true) - self::$clock[1]);
    }

    /**
     * Starts a span, a child of $parent, else of the request's SERVER span or the job's span, else a root.
     *
     * @param int $kind one of the Span::KIND_* constants
     * @param int|null $start Unix nanoseconds, now when null
     */
    public function startSpan(string $name, int $kind = Span::KIND_INTERNAL, iterable $attributes = [],
        ?Span $parent = null, ?int $start = null): Span
    {
        $root = $this->client->enterSpan($kind);
        $parent = $parent ?? $root;
        if ($parent !== null) {
            $traceId = $parent->traceIdBinary();
            $parentId = $parent->spanIdBinary();
        } else {
            $request = $this->client->requestId();
            $traceId = $request !== null ? \hex2bin($request) : self::id(16);
            $parentId = '';
        }
        $span = new Span($this, $traceId, self::id(8), $parentId, $name, $kind, $start ?? self::now());
        $span->setAttributes($attributes);
        if ($parent === null && ($kind === Span::KIND_SERVER || $span->isJob())) {
            $this->client->setRoot($span);
        }
        return $span;
    }

    /** @internal {@see Span::end()} */
    public function ended(Span $span): void
    {
        $this->pending[] = $span->encode();
        if (\count($this->pending) >= self::PENDING) {
            $this->client->flush();
        }
    }

    /**
     * @internal
     * @return array{string,string[]}|null the scope and the spans to export, which the tracer no longer holds
     */
    public function drain(): ?array
    {
        if (!$this->pending) {
            return null;
        }
        $spans = $this->pending;
        $this->pending = [];
        return [$this->scope, $spans];
    }

    /** $n random bytes, not all zero. */
    private static function id(int $n): string
    {
        do {
            $id = \random_bytes($n);
        } while (\trim($id, "\0") === '');
        return $id;
    }
}
