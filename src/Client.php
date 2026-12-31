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

    /** `http.route` as the trace mapping reads it */
    private const ROUTE = '~^/[A-Za-z0-9_./{}:*$\[\]-]{0,127}$~D';
    /** Automatic spans stop once a request or job has this many, its root included: a loop must not flood it. */
    private const MAX_SPANS = 512;

    /** @var self|null the client of the request in progress */
    private static $current;
    /** @var int */
    private static $sent = 0;
    /** @var int */
    private static $dropped = 0;
    /** @var int */
    private static $spansDropped = 0;
    /**
     * @var array<int,array{\WeakReference,int,bool}> the connection ids learned, and whether PHP keeps the connection for a
     *     later request, by object id; the reference tells a reused one
     */
    private static $pdo = [];

    /** @var Config */
    private $config;
    /** @var bool the extension captures `http` and signals */
    private $extension;
    /** @var string|null the private Ember trace ID, without the extension */
    private $request;
    /** @var array|null $_SERVER as the server passed it, for an HTTP request: scripts may rewrite theirs */
    private $server;
    /** @var string|null trusted template, '' for router miss, null without router knowledge */
    private $route;
    /** @var string|null the script PHP serves an HTTP request with; null for the command line and worker scopes */
    private $script;
    /** @var Span|null the SERVER span of the request or the span of the job, the default parent of other spans */
    private $root;
    /** @var bool the client opened $root itself, so it also ends it */
    private $ownsRoot = false;
    /** @var bool another tracing SDK owns the request's SERVER span */
    private $externalSpans = false;
    /** @var int spans started in this request or job */
    private $spans = 0;
    /** @var string */
    private $principal = '';
    /** @var string|null what {@see self::setActor()} set, over the configured actor key */
    private $actor;
    /** @var array<string> what {@see self::setFingerprint()} set, by key */
    private $fingerprint = [];
    /** @var Access|null what the database gave and changed, for an HTTP request in progress */
    private $access;
    /** @var array{float,int} Unix seconds and hrtime when the client started */
    private $clock;
    /** @var int|null hrtime when the counting buffer ended, and with it the response */
    private $endedAt;
    /** @var int bytes the script output through the counting buffer */
    private $size = 0;
    /** @var int the counting buffer's level (ob_get_status), -1 without one */
    private $level = -1;
    /** @var bool */
    private $started = false;
    /** @var bool the process goes on after this unit of work */
    private $scoped = false;
    /** @var array<string,array{int,string}> the connections signaled that stay open after this request */
    private $kept = [];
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
    /** @var bool an explicit PHP queue never falls through to another transport */
    private $pure = false;
    /** @var array<string,Tracer> */
    private $tracers = [];
    /** @var string|null the encoded Resource */
    private $resource;

    public function __construct(?Config $config = null)
    {
        $this->config = $config ?? Config::fromIni();
        $this->extension = \extension_loaded('ember');
        if (!$this->extension) {
            if ($this->config->keyFile !== '' || $this->config->node !== '') {
                $this->native = new NativeSender($this->config);
            } else {
                $this->pure = $this->config->phpQueue !== '';
            }
        }
    }

    /** The selected transport, not a delivery acknowledgement or a health check. */
    public function backend(): string
    {
        if (!$this->config->enabled) {
            return 'disabled';
        }
        if ($this->extension) {
            return 'extension';
        }
        return $this->native ? 'native' : ($this->pure ? 'php' : 'agent');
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
        $this->begin(false);
    }

    /**
     * Start one explicit unit of work in a sequential worker. Pair with finish() or finishHttp().
     * No process shutdown callbacks or output buffers. A PHP extension request cannot be subdivided.
     *
     * @param bool $http whether it may end with finishHttp(); a job has no `http` event, so nothing is kept for it
     */
    public function startScope(bool $http = true): void
    {
        if (!$this->extension && self::$current === null) {
            $this->begin(true, $http);
        }
    }

    private function begin(bool $scoped, bool $http = false): void
    {
        if ($this->started || !$this->config->enabled) {
            return;
        }
        $this->guard(function () use ($scoped, $http) {
            if (!$this->extension) {
                $request = \bin2hex(\random_bytes(16));
                if ($request === '00000000000000000000000000000000') {
                    return;
                }
                $this->request = $request;
            }
            $this->started = true;
            $this->scoped = $scoped;
            $this->clock = [\microtime(true), \hrtime(true)];
            self::$current = $this;
            if (!$scoped && \PHP_SAPI !== 'cli' && \PHP_SAPI !== 'phpdbg' && isset($_SERVER['REQUEST_METHOD'])) {
                $this->script = (string) ($_SERVER['SCRIPT_NAME'] ?? '');
            }
            if ($this->config->access && !$this->extension && ($http || $this->script !== null)) {
                $this->access = new Access($this->config->frameworkTables);
            }
            if ($this->extension) {
                $this->ended = true;
                $this->atShutdown();
                return;
            }
            $this->signal(self::SIGNAL_REQUEST_START);
            if ($scoped) {
                $this->ended = true;
                return;
            }
            if ($this->script !== null) {
                $this->server = $_SERVER;
                \ob_start(function ($buffer, $phase) {
                    if (!($phase & \PHP_OUTPUT_HANDLER_CLEAN)) {
                        $this->size += \strlen($buffer);
                    }
                    if ($phase & \PHP_OUTPUT_HANDLER_FINAL) {
                        $this->ended = true;
                        if (!($phase & \PHP_OUTPUT_HANDLER_CLEAN)) {
                            $this->endedAt = \hrtime(true);
                        }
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
        $this->complete(null, null);
    }

    /** End a worker HTTP scope with its own CGI variables, request body, status and response byte count. */
    public function finishHttp(array $server, string $body, int $status, int $size): void
    {
        if (!$this->extension && $this->started && !$this->finished && $this->server === null) {
            $this->server = $server;
            $this->size = $size;
            $this->complete($body, $status);
        }
    }

    private function complete(?string $body, ?int $status): void
    {
        if (!$this->started || $this->finished) {
            return;
        }
        $this->finished = true;
        $this->guard(function () use ($body, $status) {
            try {
                if ($this->ownsRoot) {
                    $this->endRoot();
                }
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
                        $this->principal, $this->actor, $size, $this->route, $body, $status, $this->fingerprint,
                        $this->duration(), $this->access !== null ? $this->access->encode() : '');
                    $submission === null ? self::$dropped++ : $this->send($submission);
                }
                $this->flush();
                if (!$this->extension) {
                    // What runs on them from here on is no longer this request's.
                    foreach ($this->kept as [$id, $server]) {
                        $this->signal(self::SIGNAL_DATABASE_CONNECTION, $id, $server);
                    }
                    $this->signal(self::SIGNAL_REQUEST_END);
                }
            } finally {
                if ($this->socket) {
                    \fclose($this->socket);
                }
                $this->socket = null;
                $this->root = null;
                if ($this->access !== null) {
                    $this->access->close();
                    $this->access = null;
                }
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

    /**
     * Accept only declared route templates that also fit the trace mapping. Never pass an actual URL. The request's
     * SERVER span gets the same `http.route`.
     */
    public function setRoute(string $route): bool
    {
        if ($route !== '' && !\preg_match(self::ROUTE, $route)) {
            return false;
        }
        if ($this->extension && \function_exists('ember_set_route')) {
            \ember_set_route($route);
        }
        $this->route = $route;
        if ($route !== '' && $this->root !== null && !$this->root->isJob()) {
            $this->root->setAttribute('http.route', $route);
        }
        return true;
    }

    /**
     * Counts a span and returns its default parent: the span of the job in progress, else the request's SERVER span,
     * opened here when the service itself has none. A SERVER or job span the service starts first becomes that parent
     * ({@see self::setRoot()}).
     *
     * @internal for {@see Tracer}
     */
    public function enterSpan(int $kind): ?Span
    {
        $this->leaveJob();
        $this->spans++;
        if ($this->root === null && $kind !== Span::KIND_SERVER && $this->script !== null && !$this->externalSpans
            && !$this->finished) {
            $this->ownsRoot = true;
            $method = \strtoupper((string) $_SERVER['REQUEST_METHOD']);
            if (!\in_array($method, ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE'],
                true)) {
                $method = '_OTHER';
            }
            $start = $_SERVER['REQUEST_TIME_FLOAT'] ?? null;
            $this->tracer()->startSpan($method, Span::KIND_SERVER, ['http.request.method' => $method], null,
                $start !== null ? (int) ((float) $start * 1e9) : null);
        }
        return $this->root;
    }

    /** @internal for {@see Tracer}: the first SERVER span of the request, or a job's span, heads its trace */
    public function setRoot(Span $span): void
    {
        $this->root = $span;
        if ((string) $this->route !== '' && !$span->isJob()) {
            $span->setAttribute('http.route', $this->route);
        }
    }

    /** A worker can run several jobs under one client: once a job's span ended, the next root heads its own trace. */
    private function leaveJob(): void
    {
        if ($this->root !== null && $this->root->isJob() && $this->root->hasEnded()) {
            $this->root = null;
            $this->spans = 0;
        }
    }

    /** @internal whether another automatic span still fits the request's trace, or there is no trace to add it to */
    public function acceptsSpan(): bool
    {
        $this->leaveJob();
        return !$this->finished && ($this->root !== null || ($this->script !== null && !$this->externalSpans))
            && $this->spans + ($this->root === null ? 1 : 0) < self::MAX_SPANS;
    }

    /** @internal for {@see OpenTelemetry\SpanExporter}: its SERVER span replaces the one the client would open */
    public function useExternalSpans(): void
    {
        $this->externalSpans = true;
    }

    /**
     * The `http.route` of a SERVER span another tracing SDK declared $declared for, as the `http` event names it:
     * the route set here wins, else $declared becomes the request's route, else the script.
     *
     * @internal for {@see OpenTelemetry\SpanExporter}
     */
    public function reconcileRoute(string $declared): string
    {
        if ($this->route === null && $declared !== '') {
            $this->setRoute('/' . \ltrim($declared, '/'));
        }
        return $this->route ?? ($declared !== '' ? $declared : $this->scriptRoute());
    }

    private function scriptRoute(): string
    {
        return \preg_match(self::ROUTE, (string) $this->script) ? (string) $this->script : '';
    }

    /** Ends the SERVER span the client opened, with the route and outcome of the `http` event. */
    private function endRoot(): void
    {
        $status = \http_response_code() ?: 200;
        if ((string) $this->route === '' && ($this->route === null || ($status !== 404 && $status !== 405))
            && $this->scriptRoute() !== '') {
            $this->root->setAttribute('http.route', $this->scriptRoute());
        }
        $last = \error_get_last();
        if ($status >= 500 || ($last !== null && \in_array($last['type'],
            [\E_ERROR, \E_PARSE, \E_CORE_ERROR, \E_COMPILE_ERROR, \E_USER_ERROR], true))) {
            $this->root->setStatus(Span::STATUS_ERROR);
        }
        $this->root->end();
    }

    /** Microseconds from the request's start to the end of its response, by the monotonic clock once the client started. */
    private function duration(): int
    {
        $start = $this->server['REQUEST_TIME_FLOAT'] ?? null;
        if (!\is_numeric($start)) {
            return 0;
        }
        [$wall, $monotonic] = $this->clock;
        return \max(0, (int) ((($this->endedAt ?? \hrtime(true)) - $monotonic) / 1e3 + ($wall - (float) $start) * 1e6));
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
     * Adds a pair to what this request's client software shows of itself, such as the version of an app; the last value of
     * a key wins, also over what the SDK reads itself. Never name a user here. A key is 1 to 64 of `[a-z0-9._-]` and not
     * `caller`, a value 1 to 1024 bytes; anything else, and a 33rd key, is ignored.
     */
    public function setFingerprint(string $key, string $value): void
    {
        if (\strlen($value) > Http::TRAIT_LIMIT || $key === 'caller' || !\preg_match('/^[a-z0-9._-]{1,64}$/D', $key)
            || (!isset($this->fingerprint[$key]) && \count($this->fingerprint) >= Http::TRAITS)) {
            return;
        }
        $value = Pb::utf8($value);
        if ($value !== '' && \strlen($value) <= Http::TRAIT_LIMIT) {
            $this->fingerprint[$key] = $value;
        }
    }

    /**
     * Records whose request this is: the service's own record of the signed-in person, as the database returned it (`id`,
     * `role`, `organisation_id`, …). The last call wins, null forgets. With it Ember learns who may do what with which
     * records. The record stays on this host: only names of columns, forms and keyed hashes leave it.
     */
    public function setPerson(?array $record): void
    {
        if ($this->access !== null) {
            $this->access->person($record);
        }
    }

    /**
     * Records that the service asked its own code whether somebody may do $name, such as `update-letter`.
     *
     * @param string $kind the table of the record it was about, '' for none
     */
    public function claim(string $name, bool $allowed, string $kind = ''): void
    {
        if ($this->access !== null) {
            $this->access->claim($name, $allowed, $kind);
        }
    }

    /**
     * Leaves out the statements about $tables from now on, as {@see Config::$frameworkTables} does: for a framework that
     * finds the request's client already started.
     *
     * @param string[] $tables
     */
    public function ignoreTables(array $tables): void
    {
        if ($this->access !== null) {
            $this->access->ignore($tables);
        }
    }

    /**
     * Records a statement of a database layer that {@see self::watch()} and {@see Mysqli} do not reach.
     *
     * @param array $bound the values sent beside $sql, by position from 0 or by name
     * @param int $count rows it returned, changed or deleted
     * @param array<array<string,mixed>|object> $rows those it returned; the first 12 count
     * @param bool $mysql whether $sql is in MariaDB's and MySQL's dialect
     * @param int $columns how many the statement has, 0 when unknown: with fewer names in a row two are the same, and its rows
     *     are left out
     */
    public function statement(string $sql, array $bound, int $count, array $rows, bool $mysql, int $columns = 0): void
    {
        if ($this->access !== null && ($at = $this->access->statement($sql, $mysql, $bound, $count)) !== null) {
            foreach ($rows as $row) {
                if (!$this->access->row($at, $row, $columns)) {
                    break;
                }
            }
        }
    }

    /**
     * From now on observes the statements of $pdo in every request: which records the database gives and changes. It sets
     * `PDO::ATTR_STATEMENT_CLASS`, so call it once, right after connecting. A statement prepared before is not observed.
     *
     * @return bool false when it cannot: PHP allows no statement class on a persistent connection, one that the service set
     *     itself stays, and the extension takes no part in this
     */
    public function watch(\PDO $pdo): bool
    {
        if ($this->extension || !$this->config->enabled || !$this->config->access) {
            return false;
        }
        return self::guard(static function () use ($pdo) {
            if ($pdo->getAttribute(\PDO::ATTR_PERSISTENT)) {
                return false;
            }
            $class = $pdo->getAttribute(\PDO::ATTR_STATEMENT_CLASS)[0];
            if ($class !== \PDOStatement::class) {
                return $class === PdoStatement::class;
            }
            $driver = $pdo->getAttribute(\PDO::ATTR_DRIVER_NAME);
            return $pdo->setAttribute(\PDO::ATTR_STATEMENT_CLASS,
                [PdoStatement::class, [$driver === 'mysql', $driver !== 'sqlite']]);
        }) === true;
    }

    /** @internal what the request in progress collects, null when there is none or nothing is to be collected */
    public static function access(): ?Access
    {
        return self::$current !== null ? self::$current->access : null;
    }

    /**
     * Signals that the request uses the database connection the server numbered $id (`mysqli_thread_id`,
     * MariaDB's `CONNECTION_ID()`, PostgreSQL's `pg_get_pid`) on $server, the server it reached: `HOST:PORT`
     * (an IPv6 address in brackets) or `unix:PATH` (PostgreSQL: the socket file, `DIR/.s.PGSQL.PORT`), sent in its
     * canonical form (docs/contract.md, "Server addresses"); anything else is not signaled. The database sensor's
     * statements on that connection then join the request ({@see Mysqli} and {@see self::pdoConnection()} call it). The
     * extension signals mysqli and pgsql connections itself. Scheduled delivery cannot signal connections in time for the
     * join.
     *
     * A connection that stays open when the request finishes then belongs to no request, which the client signals: every one
     * after {@see self::startScope()}, else a $persistent one, which PHP keeps for the next request. A client that was not
     * started signals a connection that no request uses yet, as a worker opens before its first job.
     */
    public function databaseConnection(int $id, string $server, bool $persistent = false): void
    {
        if ($this->signalsConnections() && $id > 0) {
            $this->guard(function () use ($id, $server, $persistent) {
                $server = Pure\Server::normalize($server);
                if ($server !== null) {
                    $this->signal(self::SIGNAL_DATABASE_CONNECTION, $id, $server);
                    if ($this->scoped || $persistent) {
                        $this->kept["$id $server"] = [$id, $server];
                    }
                }
            });
        }
    }

    /**
     * Signals that the request uses the PostgreSQL, MySQL or MariaDB connection behind $pdo on $server, as
     * {@see self::databaseConnection()} takes it. Call it in every request or job that uses the connection, the first time
     * right after connecting. Other drivers are not signaled.
     *
     * PostgreSQL's driver knows the number the server gave the connection. pdo_mysql does not expose it, so the first call for
     * an object runs `SELECT CONNECTION_ID()`, unless $ask is false. Like any statement that changes what `lastInsertId()`,
     * `FOUND_ROWS()` and `ROW_COUNT()` say, so ask right after connecting. It fails, without harm, while an unbuffered result
     * is open.
     *
     * @return bool whether the connection was signaled
     */
    public function pdoConnection(\PDO $pdo, string $server, bool $ask = true): bool
    {
        // Never ask the database for an id that cannot be sent.
        if (!$this->signalsConnections() || Pure\Server::normalize($server) === null) {
            return false;
        }
        $known = self::$pdo[\spl_object_id($pdo)] ?? null;
        if ($known === null || $known[0]->get() !== $pdo) {
            $id = self::pdoConnectionId($pdo, $ask);
            if ($id === null) {
                return false;
            }
            $known = [\WeakReference::create($pdo), $id, self::guard(static function () use ($pdo) {
                return (bool) $pdo->getAttribute(\PDO::ATTR_PERSISTENT);
            }) === true];
            self::$pdo[\spl_object_id($pdo)] = $known;
        }
        $this->databaseConnection($known[1], $server, $known[2]);
        return true;
    }

    private static function pdoConnectionId(\PDO $pdo, bool $ask): ?int
    {
        $id = self::guard(static function () use ($pdo, $ask) {
            $driver = $pdo->getAttribute(\PDO::ATTR_DRIVER_NAME);
            if ($driver === 'pgsql') {
                // Pdo\Pgsql, of PHP 8.4. PHP 8.5 deprecates the older name, the only one `new PDO` has.
                return \method_exists($pdo, 'getPid') ? $pdo->getPid() : $pdo->pgsqlGetPid();
            }
            if ($driver !== 'mysql' || !$ask) {
                return null;
            }
            $emulate = $pdo->getAttribute(\PDO::ATTR_EMULATE_PREPARES);
            $pdo->setAttribute(\PDO::ATTR_EMULATE_PREPARES, true); // one round trip instead of two
            try {
                $statement = $pdo->prepare('SELECT CONNECTION_ID()', [\PDO::ATTR_STATEMENT_CLASS => [\PDOStatement::class]]);
                $statement->execute();
                $id = (int) $statement->fetchColumn();
                $statement->closeCursor();
                return $id;
            } finally {
                $pdo->setAttribute(\PDO::ATTR_EMULATE_PREPARES, $emulate);
            }
        });
        return \is_int($id) && $id > 0 ? $id : null;
    }

    private function signalsConnections(): bool
    {
        return !$this->extension && !$this->pure && $this->config->enabled && !$this->finished;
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
                // PHP discards the buffers without ending them when a request exhausts its memory
                if ($this->ended || \ob_get_level() <= $this->level) {
                    $this->finish();
                }
            });
        });
    }

    private function signal(int $signal, int $connection = 0, string $server = ''): void
    {
        // Every PHP queue item carries its own request key. There is no cross-request state to signal.
        if ($this->pure) {
            return;
        }
        // A connection after the request, or of a client that serves none, has no request.
        $request = $signal === self::SIGNAL_DATABASE_CONNECTION && $this->finished ? '' : (string) $this->request;
        $this->send("\x01" . Pb::bytes(3, Pb::uint(1, $signal) . Pb::str(2, $request)
            . Pb::uint(3, $connection) . Pb::str(4, $server)));
    }

    /** One non-blocking submission; false when it was dropped. */
    private function send(string $submission): bool
    {
        if ($this->pure) {
            try {
                $sent = \PHP_VERSION_ID >= 80200 && \PHP_INT_SIZE === 8 && \extension_loaded('sodium')
                    && Pure\Queue::push($this->config->phpQueue, $submission, (string) $this->request);
            } catch (\Throwable $e) {
                $sent = false;
            }
        } else {
            $sent = $this->native ? $this->native->push($submission) : $this->datagram($submission);
        }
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
    private static function guard(callable $f)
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
