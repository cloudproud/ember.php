<?php

namespace Ember;

/**
 * mysqli that signals each connection it opens (`SIGNAL_DATABASE_CONNECTION`), so the database
 * sensor's statements join the request: use `new Ember\Mysqli(...)` in place of `new mysqli(...)`. Opt-in, for
 * services without the extension, which signals mysqli connections itself.
 */
class Mysqli extends \mysqli
{
    public function __construct($hostname = null, $username = null, $password = null, $database = null, $port = null,
        $socket = null)
    {
        parent::__construct(...\func_get_args());
        if (\func_num_args()) {
            $this->signal($hostname, $port, $socket);
        }
    }

    #[\ReturnTypeWillChange]
    public function connect($hostname = null, $username = null, $password = null, $database = null, $port = null,
        $socket = null)
    {
        $connected = parent::connect(...\func_get_args());
        $this->signal($hostname, $port, $socket);
        return $connected;
    }

    #[\ReturnTypeWillChange]
    public function real_connect($hostname = null, $username = null, $password = null, $database = null,
        $port = null, $socket = null, $flags = 0)
    {
        $connected = parent::real_connect(...\func_get_args());
        if ($connected) {
            $this->signal($hostname, $port, $socket);
        }
        return $connected;
    }

    /**
     * Signals the connection with the server it reached as mysqlnd chooses it: the host (`mysqli.default_host`, else
     * `localhost`; a `p:` persistent prefix is not part of it) is the unix socket when it is `localhost` (the socket,
     * `mysqli.default_socket`, else /tmp/mysql.sock), else TCP to the port (`mysqli.default_port`, else 3306).
     */
    private function signal($hostname, $port, $socket): void
    {
        $client = Client::current();
        if ($client === null) {
            return;
        }
        \set_error_handler(static function () {
            return true;
        });
        try {
            if (!\mysqli_connect_errno()) {
                $host = (string) ($hostname ?: \ini_get('mysqli.default_host'));
                if (\strlen($host) > 2 && \strncasecmp($host, 'p:', 2) === 0) {
                    $host = (string) \substr($host, 2);
                }
                if ($host === '' || \strcasecmp($host, 'localhost') === 0) {
                    $server = 'unix:' . ($socket ?: \ini_get('mysqli.default_socket') ?: '/tmp/mysql.sock');
                } else {
                    $port = (int) ($port ?: \ini_get('mysqli.default_port')) ?: 3306;
                    $server = (\strpos($host, ':') !== false && $host[0] !== '[' ? "[$host]" : $host) . ':' . $port;
                }
                $client->databaseConnection((int) \mysqli_thread_id($this), $server);
            }
        } catch (\Throwable $e) {
        } finally {
            \restore_error_handler();
        }
    }
}
