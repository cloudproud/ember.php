<?php

namespace Ember;

/**
 * mysqli that signals each connection it opens (`SIGNAL_DATABASE_CONNECTION`), so the database
 * sensor's statements join the request, and adds a CLIENT span per statement to the request's trace: use
 * `new Ember\Mysqli(...)` in place of `new mysqli(...)`. Opt-in. The extension signals mysqli connections itself.
 * Spans carry the statement's verb, server and database, never SQL or parameters. `execute_query()` and the
 * procedural functions run without a span.
 */
class Mysqli extends \mysqli
{
    /** @var array<string,string|int> the span attributes of the connection, empty before it is connected */
    private $server = [];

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
        return $this->traced((string) $query, function () use ($query, $resultmode) {
            return parent::query($query, $resultmode);
        });
    }

    #[\ReturnTypeWillChange]
    public function real_query($query)
    {
        return $this->traced((string) $query, function () use ($query) {
            return parent::real_query($query);
        });
    }

    #[\ReturnTypeWillChange]
    public function multi_query($query)
    {
        return $this->traced((string) $query, function () use ($query) {
            return parent::multi_query($query);
        });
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
        });
    }

    /**
     * Runs one statement in a CLIENT span, an error when it returns false or throws.
     *
     * @internal
     */
    public function traced(string $sql, callable $run)
    {
        $client = $this->server ? Client::current() : null;
        if ($client === null || !$client->acceptsSpan()) {
            return $run();
        }
        $span = $client->tracer()->startSpan('db.query', Span::KIND_CLIENT, $this->server);
        $verbs = 'SELECT|INSERT|UPDATE|DELETE|REPLACE|CREATE|ALTER|DROP|TRUNCATE|CALL';
        if (\preg_match("~^[\\s(]*($verbs)\\b~i", $sql, $m)) {
            $span->setAttribute('db.operation.name', \strtoupper($m[1]));
        }
        $failed = true;
        try {
            $result = $run();
            $failed = $result === false;
            return $result;
        } finally {
            if ($failed) {
                $span->setStatus(Span::STATUS_ERROR);
            }
            $span->end();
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
        \set_error_handler(static function () {
            return true;
        });
        try {
            if (!\mysqli_connect_errno()) {
                $host = (string) ($hostname ?: \ini_get('mysqli.default_host'));
                if (\strlen($host) > 2 && \strncasecmp($host, 'p:', 2) === 0) {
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
                $client = Client::current();
                if ($client !== null) {
                    $client->databaseConnection((int) \mysqli_thread_id($this), $server);
                }
            }
        } catch (\Throwable $e) {
        } finally {
            \restore_error_handler();
        }
    }
}
