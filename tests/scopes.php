<?php
// Exercise the Composer entry point on every SDK PHP, including versions without the optional worker.
declare(strict_types=1);

use Ember\Client;
use Ember\Config;

require __DIR__ . '/../vendor/autoload.php';

$path = sys_get_temp_dir() . '/ember-' . bin2hex(random_bytes(8));
$socket = stream_socket_server('udg://' . $path, $errno, $error, STREAM_SERVER_BIND);
stream_set_blocking($socket, false);
try {
    $previous = null;
    // "GET http://shop.test HTTP/1.1" has no path; without a script either, the route is the root.
    foreach ([['/orders/{id}', '/orders/42', '/index.php', '/orders/{id}'], [null, '/orders/42', '/index.php', '/index.php'],
        [null, '', '', '/']] as [$route, $uri, $script, $named]) {
        $client = new Client(new Config($path));
        $client->startScope();
        $id = ember_trace_id();
        if (!$id || $id === $previous) {
            throw new RuntimeException('Each request needs a fresh trace ID');
        }
        if ($route !== null) {
            ember_set_route($route);
        }
        $client->finishHttp(['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => $uri,
            'SCRIPT_NAME' => $script, 'REQUEST_TIME_FLOAT' => microtime(true)], '', 200, 17);
        if (Client::current() !== null || ember_trace_id() !== null) {
            throw new RuntimeException('Finished scope leaked into the next request');
        }
        foreach (['start', 'http', 'end'] as $kind) {
            $bytes = stream_socket_recvfrom($socket, 196608);
            if (!$bytes || strpos($bytes, $id) === false
                || ($kind === 'http' && strpos($bytes, "\x0a\x06method\x12\x03GET") === false)
                || ($kind === 'http' && strpos($bytes, "\x0a\x05route\x12" . chr(strlen($named)) . $named) === false)) {
                throw new RuntimeException("Wrong trace or route on $kind submission");
            }
        }
        $previous = $id;
    }
} finally {
    fclose($socket);
    unlink($path);
}
