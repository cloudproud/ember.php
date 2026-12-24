<?php

namespace Ember;

/**
 * A span of a {@see Tracer}. It is exported once ended, with the request's other spans, when the request finishes
 * or its tracer holds 512 ended spans. Kinds and status codes are OTLP's.
 */
final class Span
{
    public const KIND_INTERNAL = 1;
    public const KIND_SERVER = 2;
    public const KIND_CLIENT = 3;
    public const KIND_PRODUCER = 4;
    public const KIND_CONSUMER = 5;

    public const STATUS_UNSET = 0;
    public const STATUS_OK = 1;
    public const STATUS_ERROR = 2;

    /** @var Tracer */
    private $tracer;
    /** @var string 16 bytes */
    private $traceId;
    /** @var string 8 bytes */
    private $spanId;
    /** @var string 8 bytes, or empty for a root */
    private $parentSpanId;
    /** @var string */
    private $name;
    /** @var int */
    private $kind;
    /** @var int Unix nanoseconds */
    private $start;
    /** @var int|null Unix nanoseconds, once ended */
    private $end;
    /** @var array<string,mixed> */
    private $attributes = [];
    /** @var array<array{string,int,array}> */
    private $events = [];
    /** @var int */
    private $status = self::STATUS_UNSET;
    /** @var string */
    private $statusMessage = '';

    /** @internal {@see Tracer::startSpan()} */
    public function __construct(Tracer $tracer, string $traceId, string $spanId, string $parentSpanId, string $name,
        int $kind, int $start)
    {
        $this->tracer = $tracer;
        $this->traceId = $traceId;
        $this->spanId = $spanId;
        $this->parentSpanId = $parentSpanId;
        $this->name = $name;
        $this->kind = $kind;
        $this->start = $start;
    }

    /** The trace ID: 32 lowercase hex digits. */
    public function traceId(): string
    {
        return \bin2hex($this->traceId);
    }

    /** The span ID: 16 lowercase hex digits. */
    public function spanId(): string
    {
        return \bin2hex($this->spanId);
    }

    /** @internal */
    public function traceIdBinary(): string
    {
        return $this->traceId;
    }

    /** @internal */
    public function spanIdBinary(): string
    {
        return $this->spanId;
    }

    /** @param string|bool|int|float|array $value a list, or a map with string keys; both can nest */
    public function setAttribute(string $key, $value): self
    {
        if ($this->end === null) {
            $this->attributes[$key] = $value;
        }
        return $this;
    }

    public function setAttributes(iterable $attributes): self
    {
        foreach ($attributes as $key => $value) {
            $this->setAttribute((string) $key, $value);
        }
        return $this;
    }

    /** @param int|null $time Unix nanoseconds, now when null */
    public function addEvent(string $name, iterable $attributes = [], ?int $time = null): self
    {
        if ($this->end === null) {
            $attrs = [];
            foreach ($attributes as $key => $value) {
                $attrs[(string) $key] = $value;
            }
            $this->events[] = [$name, $time ?? Tracer::now(), $attrs];
        }
        return $this;
    }

    public function setStatus(int $code, string $message = ''): self
    {
        if ($this->end === null) {
            $this->status = $code;
            $this->statusMessage = $code === self::STATUS_ERROR ? $message : '';
        }
        return $this;
    }

    /** Ends the span; later calls change nothing. @param int|null $time Unix nanoseconds, now when null */
    public function end(?int $time = null): void
    {
        if ($this->end !== null) {
            return;
        }
        $this->end = \max($time ?? Tracer::now(), $this->start);
        $this->tracer->ended($this);
    }

    /** @internal whether the span names a background job, which has no HTTP route */
    public function isJob(): bool
    {
        return isset($this->attributes['ember.job']);
    }

    /** @internal */
    public function hasEnded(): bool
    {
        return $this->end !== null;
    }

    /** @internal the encoded OTLP Span */
    public function encode(): string
    {
        return Otlp::span($this->traceId, $this->spanId, $this->parentSpanId, $this->name, $this->kind, $this->start,
            (int) $this->end, $this->attributes, $this->events, $this->status, $this->statusMessage);
    }
}
