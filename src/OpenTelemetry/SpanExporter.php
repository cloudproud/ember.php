<?php

namespace Ember\OpenTelemetry;

use Ember\Client;
use Ember\Otlp;
use OpenTelemetry\SDK\Common\Future\CancellationInterface;
use OpenTelemetry\SDK\Common\Future\CompletedFuture;
use OpenTelemetry\SDK\Common\Future\FutureInterface;
use OpenTelemetry\SDK\Trace\SpanDataInterface;
use OpenTelemetry\SDK\Trace\SpanExporterInterface;

// Defined only with open-telemetry/sdk installed: the SDK does not depend on it.
if (\interface_exists(SpanExporterInterface::class)) {
    /**
     * Exports the spans of the OpenTelemetry SDK to Ember through a {@see Client}, as `Submission.traces`, with
     * their own resource and scope. Use it in a `SimpleSpanProcessor` (each span is sent as it ends) or a
     * `BatchSpanProcessor`, but flush the processor before the request ends: Ember stamps spans with the request
     * their process serves when they arrive. The request's SERVER span and `http` event name the same route: the
     * one given to `ember_set_route()`, else the span's own `http.route`, else the script.
     */
    final class SpanExporter implements SpanExporterInterface
    {
        /** OpenTelemetry\API\Trace\SpanKind (internal, client, server, producer, consumer) to OTLP's SpanKind. */
        private const KINDS = [0 => 1, 1 => 3, 2 => 2, 3 => 4, 4 => 5];
        /** OpenTelemetry\API\Trace\StatusCode to OTLP's Status.code. */
        private const STATUS = ['Unset' => 0, 'Ok' => 1, 'Error' => 2];

        /** @var Client */
        private $client;
        /** @var bool */
        private $running = true;

        public function __construct(Client $client)
        {
            $this->client = $client;
            $client->useExternalSpans();
        }

        public function export(iterable $batch, ?CancellationInterface $cancellation = null): FutureInterface
        {
            if (!$this->running) {
                return new CompletedFuture(false);
            }
            $groups = [];
            foreach ($batch as $span) {
                $resource = $span->getResource();
                $scope = $span->getInstrumentationScope();
                $encodedResource = Otlp::resource($resource->getAttributes(),
                    $resource->getAttributes()->getDroppedAttributesCount());
                $encodedScope = Otlp::scope($scope->getName(), (string) $scope->getVersion(), $scope->getAttributes());
                $key = $encodedResource . "\0" . $encodedScope;
                $groups[$key] = $groups[$key] ?? [$encodedResource, $encodedScope, [],
                    (string) $resource->getSchemaUrl(), (string) $scope->getSchemaUrl()];
                $groups[$key][2][] = $this->span($span);
            }
            return new CompletedFuture($this->client->export(\array_values($groups)));
        }

        public function shutdown(?CancellationInterface $cancellation = null): bool
        {
            $running = $this->running;
            $this->running = false;
            return $running;
        }

        public function forceFlush(?CancellationInterface $cancellation = null): bool
        {
            return true;
        }

        private function span(SpanDataInterface $span): string
        {
            $context = $span->getContext();
            $parent = $span->getParentContext();
            $attributes = $span->getAttributes()->toArray();
            if ($span->getKind() === 2 && (!$parent->isValid() || $parent->isRemote())) {
                $declared = $attributes['http.route'] ?? '';
                $route = $this->client->reconcileRoute(\is_string($declared) ? $declared : '');
                if ($route !== '') {
                    $attributes['http.route'] = $route;
                }
            }
            $events = [];
            foreach ($span->getEvents() as $event) {
                $events[] = [$event->getName(), $event->getEpochNanos(), $event->getAttributes()];
            }
            $links = [];
            foreach ($span->getLinks() as $link) {
                $linked = $link->getSpanContext();
                $links[] = [$linked->getTraceIdBinary(), $linked->getSpanIdBinary(),
                    (string) $linked->getTraceState(), $link->getAttributes(),
                    $linked->getTraceFlags() | ($linked->isRemote() ? Otlp::FLAGS_REMOTE : 0x100)];
            }
            $status = $span->getStatus();
            return Otlp::span(
                $context->getTraceIdBinary(),
                $context->getSpanIdBinary(),
                $parent->isValid() ? $parent->getSpanIdBinary() : '',
                $span->getName(),
                self::KINDS[$span->getKind()] ?? 0,
                $span->getStartEpochNanos(),
                $span->getEndEpochNanos(),
                $attributes,
                $events,
                self::STATUS[$status->getCode()] ?? 0,
                $status->getDescription(),
                $context->getTraceFlags() | ($parent->isRemote() ? Otlp::FLAGS_REMOTE : 0x100),
                (string) $context->getTraceState(),
                $links,
                [$span->getAttributes()->getDroppedAttributesCount(), $span->getTotalDroppedEvents(),
                    $span->getTotalDroppedLinks()]
            );
        }
    }
}
