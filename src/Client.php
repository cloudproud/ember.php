<?php

namespace Ember;

use Ember\Protobuf as Pb;

/**
 * The PHP SDK (ADR 0011): for each request, the `http` event (docs/contract.md, "PHP HTTP mapping"), the request's
 * signals and its spans go to the standalone sender or the agent socket. A failed submission counts as a drop
 * ({@see self::stats()}); the service never waits for delivery.
 *
 * When the extension `ember.so` is loaded, it captures `http` and sends the signals itself; the client then only
 * exports spans, which carry the extension's private Ember trace ID, through the extension's
 * `ember_export_traces()` on its configured transport.
 */
final class Client
{
    /** The largest datagram a sensor sends. */
    public const MAX_SUBMISSION = 196608;

    private const SIGNAL_REQUEST_START = 1;
    private const SIGNAL_REQUEST_END = 2;
    private const SIGNAL_DATABASE_CONNECTION = 3;

    /** @var self|null the client of the request in progress */
    private static $current;
    /** @var int */
    private static $sent = 0;
    /** @var int */
    private static $dropped = 0;
    /** @var int */
    private static $spansDropped = 0;

    /** @var Config */
    private $config;
    /** @var bool the extension captures `http` and signals */
    private $extension;
    /** @var string|null the private Ember trace ID, without the extension */
    private $request;
    /** @var array|null $_SERVER as the server passed it, for an HTTP request: scripts may rewrite theirs */
    private $server;
    /** @var string */
    private $principal = '';
    /** @var string|null what {@see self::setActor()} set, over the configured actor key */
    private $actor;
    /** @var int bytes the script output through the counting buffer */
    private $size = 0;
    /** @var int the counting buffer's level (ob_get_status), -1 without one */
    private $level = -1;
    /** @var bool */
    private $started = false;
    /** @var bool the request's shutdown functions ran */
    private $shutdown = false;
    /** @var bool the counting buffer ended */
    private $ended = false;
    /** @var bool */
    private $finished = false;
    /** @var resource|false|null the connected socket; false when it could not be connected */
    private $socket;
    /** @var NativeSender|null standalone transport; never fall back to the socket if it fails */
    private $native;
    /** @var array<string,Tracer> */
    private $tracers = [];
    /** @var string|null the encoded Resource */
    private $resource;

    public function __construct(?Config $config = null)
    {
        $this->config = $config ?? Config::fromIni();
        $this->extension = \extension_loaded('ember');
        if (!$this->extension && ($this->config->keyFile !== '' || $this->config->node !== '')) {
            $this->native = new NativeSender($this->config);
        }
    }

    /** The client of the request in progress: the last one started. */
    public static function current(): ?self
    {
        return self::$current;
    }

    /**
     * Submissions this PHP process `sent` (accepted locally) and `dropped` (unavailable or full transport), and
     * `spans_dropped`, spans left out because one alone exceeds a submission. PHP resets them with each request
     * unless the process serves several requests in one script.
     *
     * @return array{sent:int,dropped:int,spans_dropped:int}
     */
    public static function stats(): array
    {
        return ['sent' => self::$sent, 'dropped' => self::$dropped, 'spans_dropped' => self::$spansDropped];
    }

    /**
     * Starts the request: its private Ember trace ID and `SIGNAL_REQUEST_START`, and for an HTTP request a copy of
     * $_SERVER and a pass-through output buffer that counts the response size (`ob_get_level()` is one higher).
     * Unless {@see self::finish()} is called first, the request finishes once PHP ran the shutdown functions and
     * ended that buffer. Does nothing when disabled or already started.
     */
    public function start(): void
    {
        if ($this->started || !$this->config->enabled) {
            return;
        }
        $this->guard(function () {
            if (!$this->extension) {
                $request = \bin2hex(\random_bytes(16));
                if ($request === '00000000000000000000000000000000') {
                    return;
                }
                $this->request = $request;
            }
            $this->started = true;
            self::$current = $this;
            if ($this->extension) {
                $this->ended = true;
                $this->atShutdown();
                return;
            }
            $this->signal(self::SIGNAL_REQUEST_START);
            if (\PHP_SAPI !== 'cli' && \PHP_SAPI !== 'phpdbg' && isset($_SERVER['REQUEST_METHOD'])) {
                $this->server = $_SERVER;
                \ob_start(function ($buffer, $phase) {
                    if (!($phase & \PHP_OUTPUT_HANDLER_CLEAN)) {
                        $this->size += \strlen($buffer);
                    }
                    if ($phase & \PHP_OUTPUT_HANDLER_FINAL) {
                        $this->ended = true;
                        if ($this->shutdown) {
                            $this->finish();
                        }
                    }
                    // the buffer unchanged: returning false would disable the handler
                    return $buffer;
                }, 1);
                $this->level = \ob_get_level() - 1;
            } else {
                $this->ended = true;
            }
            $this->atShutdown();
        });
    }

    /**
     * Finishes the request now: its `http` event, with the response size output so far, its ended spans and
     * `SIGNAL_REQUEST_END`. Spans not ended by then are not exported. Later calls do nothing.
     */
    public function finish(): void
    {
        if (!$this->started || $this->finished) {
            return;
        }
        $this->finished = true;
        $this->guard(function () {
            try {
                if ($this->server !== null) {
                    $size = $this->size;
                    if (!$this->ended) {
                        foreach (\ob_get_status(true) as $buffer) {
                            if ($buffer['level'] >= $this->level) {
                                $size += $buffer['buffer_used'];
                            }
                        }
                    }
                    $submission = Http::submission($this->server, $this->config, (string) $this->request,
                        $this->principal, $this->actor, $size);
                    $submission === null ? self::$dropped++ : $this->send($submission);
                }
                $this->flush();
                if (!$this->extension) {
                    $this->signal(self::SIGNAL_REQUEST_END);
                }
            } finally {
                if ($this->socket) {
                    \fclose($this->socket);
                }
                $this->socket = null;
                if (self::$current === $this) {
                    self::$current = null;
                }
            }
        });
    }

    /**
     * The request's private Ember trace ID (the extension's when it is loaded): 32 lowercase hex digits, or null
     * when there is none (not started, finished or disabled). For trusted local instrumentation only: never return
     * it to a client, put it in baggage or log it.
     */
    public function requestId(): ?string
    {
        if ($this->extension) {
            return \ember_trace_id();
        }
        return $this->finished ? null : $this->request;
    }

    /** Records the principal the script authenticated for this request; the last call wins. */
    public function setPrincipal(string $principal): void
    {
        $this->principal = $principal;
    }

    /**
     * Records the actor of this request (a token claim, a service field) over what {@see Config::$actor}
     * reads; the last call wins. The event carries the raw value; the platform keeps only its keyed hash.
     */
    public function setActor(string $actor): void
    {
        $this->actor = $actor;
    }

    /**
     * Signals that the request uses the database connection the server numbered $id (`mysqli_thread_id`,
     * MariaDB's `CONNECTION_ID()`, PostgreSQL's `pg_get_pid`) on $server, the server it reached: `HOST:PORT`
     * (an IPv6 address in brackets) or `unix:PATH` (PostgreSQL: the socket file, `DIR/.s.PGSQL.PORT`), sent in its
     * canonical form (docs/contract.md, "Server addresses"); anything else is not signaled. The database sensor's
     * statements on that connection then join the request ({@see Mysqli} calls it). The extension signals mysqli
     * and pgsql connections itself.
     */
    public function databaseConnection(int $id, string $server): void
    {
        if (!$this->extension && $this->started && !$this->finished && $id > 0) {
            $this->guard(function () use ($id, $server) {
                $server = self::serverAddress($server);
                if ($server !== null) {
                    $this->signal(self::SIGNAL_DATABASE_CONNECTION, $id, $server);
                }
            });
        }
    }

    /**
     * The canonical server address of $address (`HOST:PORT` or `unix:PATH`), as the extension writes it: a lower-case
     * name without trailing dot, an IPv4 address (also for an IPv4-mapped IPv6 one) or a bracketed RFC 5952 IPv6
     * address, and a port 1 to 65535; or an absolute path. Null when it is none, or longer than 512 bytes.
     */
    private static function serverAddress(string $address): ?string
    {
        if (\strncmp($address, 'unix:', 5) === 0) {
            return \strlen($address) > 5 && $address[5] === '/' && \strpos($address, "\0") === false
                && \strlen($address) <= 512 ? $address : null;
        }
        $colon = \strrpos($address, ':');
        if ($colon === false || !\preg_match('/^[0-9]{1,5}$/D', \substr($address, $colon + 1))) {
            return null;
        }
        $port = (int) \substr($address, $colon + 1);
        $host = \substr($address, 0, $colon);
        if ($port < 1 || $port > 65535 || $host === '') {
            return null;
        }
        $bracketed = $host[0] === '[' && \substr($host, -1) === ']';
        $ip = $bracketed ? \substr($host, 1, -1) : $host;
        $packed = \filter_var($ip, \FILTER_VALIDATE_IP) !== false ? \inet_pton($ip) : false;
        if ($bracketed !== ($packed !== false && \strlen($packed) === 16)) {
            return null; // brackets hold an IPv6 address, which needs them
        }
        if ($packed !== false && \strlen($packed) === 16
            && \strncmp($packed, \str_repeat("\0", 10) . "\xff\xff", 12) === 0) {
            $packed = \substr($packed, 12);
        }
        if ($packed !== false && \strlen($packed) === 4) {
            $host = \implode('.', \unpack('C4', $packed));
        } elseif ($packed !== false) {
            $host = '[' . self::ipv6($packed) . ']';
        } else {
            $host = \strtolower($host);
            if (\substr($host, -1) === '.') {
                $host = \substr($host, 0, -1);
            }
            if (\strlen($host) > 253 || !\preg_match('/^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/D', $host)) {
                return null;
            }
        }
        $address = $host . ':' . $port;
        return \strlen($address) <= 512 ? $address : null;
    }

    /** RFC 5952 text of a 16-byte IPv6 address (Go netip.Addr.String). */
    private static function ipv6(string $packed): string
    {
        $groups = \array_values(\unpack('n8', $packed));
        $start = $end = 0;
        for ($i = 0; $i < 8; $i++) {
            $j = $i;
            while ($j < 8 && $groups[$j] === 0) {
                $j++;
            }
            if ($j - $i >= 2 && $j - $i > $end - $start) {
                [$start, $end] = [$i, $j];
            }
        }
        $hex = \array_map('dechex', $groups);
        if ($end > $start) {
            return \implode(':', \array_slice($hex, 0, $start)) . '::' . \implode(':', \array_slice($hex, $end));
        }
        return \implode(':', $hex);
    }

    /** The tracer of an instrumentation scope; one per name and version. */
    public function tracer(string $name = 'ember', string $version = ''): Tracer
    {
        return $this->tracers[$name . "\0" . $version] ?? ($this->tracers[$name . "\0" . $version]
            = new Tracer($this, $name, $version));
    }

    /** Exports the ended spans of every tracer now. */
    public function flush(): void
    {
        $this->guard(function () {
            $groups = [];
            foreach ($this->tracers as $tracer) {
                $drained = $tracer->drain();
                if ($drained !== null) {
                    $this->resource = $this->resource ?? Otlp::resource([
                        'service.name' => $this->config->service,
                        'telemetry.sdk.name' => 'ember',
                        'telemetry.sdk.language' => 'php',
                    ]);
                    $groups[] = [$this->resource, $drained[0], $drained[1]];
                }
            }
            $this->export($groups);
        });
    }

    /**
     * Sends encoded spans as `Submission.traces`, split by span into submissions of at most MAX_SUBMISSION bytes.
     *
     * @internal for {@see Tracer} and {@see OpenTelemetry\SpanExporter}
     * @param array<array{string,string,string[],string,string}> $groups {@see Otlp::requests()}
     * @return bool every span was sent
     */
    public function export(array $groups): bool
    {
        if (!$groups || !$this->config->enabled) {
            return !$groups;
        }
        return $this->guard(function () use ($groups) {
            // the version byte, Submission.traces' tag and a length of at most 3 bytes
            [$requests, $left] = Otlp::requests($groups, self::MAX_SUBMISSION - 5);
            self::$spansDropped += $left;
            $ok = $left === 0;
            // Only the extension knows its configured transport. Never bypass it if the function is disabled.
            foreach ($requests as $request) {
                if ($this->extension) {
                    $sent = \function_exists('ember_export_traces') && \ember_export_traces($request);
                    $sent ? self::$sent++ : self::$dropped++;
                } else {
                    $sent = $this->send("\x01" . Pb::bytes(4, $request));
                }
                $ok = $sent && $ok;
            }
            return $ok;
        }) === true;
    }

    /** Finishes the request after the shutdown functions the script registers and once the buffer ended. */
    private function atShutdown(): void
    {
        // registered from a shutdown function, so it runs after those the script registers
        \register_shutdown_function(function () {
            \register_shutdown_function(function () {
                $this->shutdown = true;
                if ($this->ended) {
                    $this->finish();
                }
            });
        });
    }

    private function signal(int $signal, int $connection = 0, string $server = ''): void
    {
        $this->send("\x01" . Pb::bytes(3, Pb::uint(1, $signal) . Pb::str(2, (string) $this->request)
            . Pb::uint(3, $connection) . Pb::str(4, $server)));
    }

    /** One non-blocking submission; false when it was dropped. */
    private function send(string $submission): bool
    {
        $sent = $this->native ? $this->native->push($submission) : $this->datagram($submission);
        $sent ? self::$sent++ : self::$dropped++;
        return $sent;
    }

    private function datagram(string $submission): bool
    {
        if ($this->socket === null) {
            $this->socket = \stream_socket_client('udg://' . $this->config->socket, $errno, $errstr, 0) ?: false;
            if ($this->socket) {
                \stream_set_blocking($this->socket, false);
            }
        }
        return $this->socket && \stream_socket_sendto($this->socket, $submission) === \strlen($submission);
    }

    /** Runs $f with every warning and exception of its own swallowed: the service keeps serving. */
    private function guard(callable $f)
    {
        \set_error_handler(static function () {
            return true;
        });
        try {
            return $f();
        } catch (\Throwable $e) {
            return null;
        } finally {
            \restore_error_handler();
        }
    }
}
