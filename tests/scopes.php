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
    foreach (['/orders/{id}', null] as $route) {
        $client = new Client(new Config($path));
        $client->startScope();
        $id = ember_trace_id();
        if (!$id || $id === $previous) {
            throw new RuntimeException('Each request needs a fresh trace ID');
        }
        if ($route !== null) {
            ember_set_route($route);
        }
        $client->finishHttp(['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/orders/42',
            'SCRIPT_NAME' => '/index.php', 'REQUEST_TIME_FLOAT' => microtime(true)], '', 200, 17);
        if (Client::current() !== null || ember_trace_id() !== null) {
            throw new RuntimeException('Finished scope leaked into the next request');
        }
        foreach (['start', 'http', 'end'] as $kind) {
            $bytes = stream_socket_recvfrom($socket, 196608);
            if (!$bytes || strpos($bytes, $id) === false
                || ($kind === 'http' && strpos($bytes, 'GET ' . ($route ?? '/index.php')) === false)) {
                throw new RuntimeException("Wrong trace or route on $kind submission");
            }
        }
        $previous = $id;
    }
} finally {
    fclose($socket);
    unlink($path);
}
