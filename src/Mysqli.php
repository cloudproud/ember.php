<?php

namespace Ember;

/**
 * mysqli that signals each connection it opens (`SIGNAL_DATABASE_CONNECTION`), so the database
 * sensor's statements join the request, and adds a CLIENT span per statement to the request's trace: use
 * `new Ember\Mysqli(...)` in place of `new mysqli(...)`. Opt-in. The extension signals mysqli connections itself.
 * Spans carry the statement's template, server and database, never parameter values. `execute_query()` and the
 * procedural functions run without a span.
 *
 * It also observes which records its statements give and change ({@see Client::setPerson()}), not those of `multi_query()`.
 */
class Mysqli extends \mysqli
{
    /** @var array<string,string|int> the span attributes of the connection, empty before it is connected */
    private $server = [];
    /** @var array{int,string,bool}|null what signals the connection: its id, server and whether it is persistent */
    private $connection;
    /** @var Client|null the client that signaled it last */
    private $client;
    /** @var string|null a statement of real_query() whose result is not taken yet */
    private $untaken;

    public function __construct($hostname = null, $username = null, $password = null, $database = null, $port = null,
        $socket = null)
    {
        parent::__construct(...\func_get_args());
        if (\func_num_args()) {
            $this->signal($hostname, $port, $socket, $database);
        }
    }

    #[\ReturnTypeWillChange]
    public function connect($hostname = null, $username = null, $password = null, $database = null, $port = null,
        $socket = null)
    {
        $connected = parent::connect(...\func_get_args());
        $this->signal($hostname, $port, $socket, $database);
        return $connected;
    }

    #[\ReturnTypeWillChange]
    public function real_connect($hostname = null, $username = null, $password = null, $database = null,
        $port = null, $socket = null, $flags = 0)
    {
        $connected = parent::real_connect(...\func_get_args());
        if ($connected) {
            $this->signal($hostname, $port, $socket, $database);
        }
        return $connected;
    }

    #[\ReturnTypeWillChange]
    public function select_db($database)
    {
        $selected = parent::select_db($database);
        if ($selected) {
            $this->server['db.namespace'] = (string) $database;
        }
        return $selected;
    }

    #[\ReturnTypeWillChange]
    public function query($query, $resultmode = \MYSQLI_STORE_RESULT)
    {
        $this->untaken = null;
        $result = $this->traced((string) $query, function () use ($query, $resultmode) {
            return parent::query($query, $resultmode);
        }, !($resultmode & \MYSQLI_ASYNC));
        if ($result !== false && !($resultmode & \MYSQLI_ASYNC)) {
            $this->observe((string) $query, $result);
        }
        return $result;
    }

    #[\ReturnTypeWillChange]
    public function real_query($query)
    {
        $this->untaken = null;
        $ran = $this->traced((string) $query, function () use ($query) {
            return parent::real_query($query);
        });
        if ($ran && Client::access() !== null) {
            if ($this->field_count === 0) {
                $this->observe((string) $query, true);
            } else {
                $this->untaken = (string) $query;
            }
        }
        return $ran;
    }

    #[\ReturnTypeWillChange]
    public function store_result($mode = 0)
    {
        return $this->taken(parent::store_result(...\func_get_args()));
    }

    #[\ReturnTypeWillChange]
    public function use_result()
    {
        return $this->taken(parent::use_result());
    }

    /** The result of real_query(). */
    private function taken($result)
    {
        if ($this->untaken !== null && $result !== false) {
            $this->observe($this->untaken, $result);
        }
        $this->untaken = null;
        return $result;
    }

    /** What a statement gave or changed. An unbuffered result gives no rows and no count: only the service reads it. */
    private function observe(string $sql, $result): void
    {
        $access = Client::access();
        if ($access === null) {
            return;
        }
        try {
            $rows = $result instanceof \mysqli_result;
            $stored = $rows && $result->type === \MYSQLI_STORE_RESULT;
            $at = $access->statement($sql, true, [], $stored ? (int) $result->num_rows
                : ($rows ? 0 : (int) $this->affected_rows));
            if ($at !== null && $stored) {
                self::rows($access, $at, $result);
            }
        } catch (\Throwable $e) {
        }
    }

    /**
     * Reads the first rows of a buffered result, and puts it back at its start.
     *
     * @internal
     */
    public static function rows(Access $access, int $at, \mysqli_result $result): void
    {
        if ($result->num_rows > 0) {
            // By position: two columns can have one name.
            $names = \array_column($result->fetch_fields(), 'name');
            for ($more = true; $more && ($row = $result->fetch_row());) {
                $more = $access->values($at, $row, $names);
            }
            $result->data_seek(0);
        }
    }

    #[\ReturnTypeWillChange]
    public function multi_query($query)
    {
        $this->untaken = null;
        return $this->traced((string) $query, function () use ($query) {
            return parent::multi_query($query);
        }, false);
    }

    #[\ReturnTypeWillChange]
    public function prepare($query)
    {
        try {
            $statement = new MysqliStatement($this, (string) $query);
            if (!$statement->errno) {
                return $statement;
            }
        } catch (\mysqli_sql_exception $e) {
            return $this->traced((string) $query, static function () use ($e) {
                throw $e;
            });
        }
        // mysqli's own failure: false, with the error on the connection, which freeing the statement would clear
        unset($statement);
        return $this->traced((string) $query, function () use ($query) {
            return parent::prepare($query);
        }, false);
    }

    /**
     * Runs one statement in a CLIENT span, an error when it returns false or throws.
     *
     * @internal
     */
    public function traced($statement, callable $run, bool $count = true)
    {
        $client = $this->server ? Client::current() : null;
        $this->announce($client);
        if ($client === null || !$client->acceptsSpan()) {
            return $run();
        }
        $attributes = \is_array($statement) ? $statement : Sql::attributes($statement, 'mysql');
        $span = $client->tracer()->startSpan('db.query', Span::KIND_CLIENT, $this->server + $attributes);
        $failed = true;
        try {
            $result = $run();
            $failed = $result === false;
            // Never fetch or buffer rows to count them. An unbuffered result reports zero before it is read.
            if (!$failed && $count) {
                $verb = $attributes['db.operation.name'] ?? '';
                if ($verb === 'SELECT' && $result instanceof \mysqli_result && $result->type === \MYSQLI_STORE_RESULT) {
                    $span->setAttribute('db.response.returned_rows', $result->num_rows);
                } elseif (\in_array($verb, ['INSERT', 'UPDATE', 'DELETE', 'REPLACE'], true) && $this->affected_rows >= 0) {
                    $span->setAttribute('db.response.affected_rows', $this->affected_rows);
                }
            }
            return $result;
        } finally {
            if ($failed) {
                $span->setStatus(Span::STATUS_ERROR);
            }
            $span->end();
        }
    }

    /** Each request or job that uses the connection signals it once. */
    private function announce(?Client $client): void
    {
        if ($client !== null && $client !== $this->client && $this->connection !== null) {
            $this->client = $client;
            $client->databaseConnection(...$this->connection);
        }
    }

    /**
     * Signals the connection with the server it reached as mysqlnd chooses it: the host (`mysqli.default_host`, else
     * `localhost`; a `p:` persistent prefix is not part of it) is the unix socket when it is `localhost` (the socket,
     * `mysqli.default_socket`, else /tmp/mysql.sock), else TCP to the port (`mysqli.default_port`, else 3306).
     */
    private function signal($hostname, $port, $socket, $database): void
    {
        $this->server = [];
        $this->connection = $this->client = null;
        \set_error_handler(static function () {
            return true;
        });
        try {
            if (!\mysqli_connect_errno()) {
                $host = (string) ($hostname ?: \ini_get('mysqli.default_host'));
                $persistent = \strlen($host) > 2 && \strncasecmp($host, 'p:', 2) === 0;
                if ($persistent) {
                    $host = (string) \substr($host, 2);
                }
                $mariadb = \stripos($this->server_info, 'mariadb') !== false;
                $this->server['db.system.name'] = $mariadb ? 'mariadb' : 'mysql';
                if ((string) $database !== '') {
                    $this->server['db.namespace'] = (string) $database;
                }
                if ($host === '' || \strcasecmp($host, 'localhost') === 0) {
                    $path = $socket ?: \ini_get('mysqli.default_socket') ?: '/tmp/mysql.sock';
                    $this->server['server.address'] = $path;
                    $server = 'unix:' . $path;
                } else {
                    $port = (int) ($port ?: \ini_get('mysqli.default_port')) ?: 3306;
                    $this->server['server.address'] = $host;
                    $this->server['server.port'] = $port;
                    $server = (\strpos($host, ':') !== false && $host[0] !== '[' ? "[$host]" : $host) . ':' . $port;
                }
                $id = \mysqli_thread_id($this);
                $this->server['db.connection.id'] = (string) $id;
                $this->connection = [$id, $server, $persistent];
                $this->announce(Client::current());
            }
        } catch (\Throwable $e) {
        } finally {
            \restore_error_handler();
        }
    }
}
