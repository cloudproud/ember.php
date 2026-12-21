<?php
/** Exercise both standalone paths with a real service connection key. Only the platform can confirm delivery. */
if (PHP_SAPI === 'cli-server') {
    require '/opt/ember/sdk/autoload.php';
    $client = new Ember\Client(Ember\Config::fromIni());
    $client->start();
    $client->tracer('checkout')->startSpan('load cart')->end();
    if (extension_loaded('ember')) {
        file_put_contents('php://temp', 'checkout');
    }
    $client->finish();
    $stats = Ember\Client::stats();
    if ($stats['sent'] && !$stats['dropped'] && (!extension_loaded('ember') || !ember_stats()['dropped'])) {
        echo 'queued';
    }
    return;
}

$key = getenv('EMBER_KEY_FILE');
$node = getenv('EMBER_NODE');
if (!$key || !is_readable($key) || !is_file($key) || !$node) {
    throw new RuntimeException('set EMBER_NODE and mount its readable connection key at EMBER_KEY_FILE');
}
foreach (['extension', 'sdk'] as $mode) {
    $socket = stream_socket_server('tcp://127.0.0.1:0');
    $address = stream_socket_get_name($socket, false);
    fclose($socket);
    $options = $mode === 'extension' ? ['-d', 'extension=ember', '-d', 'ffi.enable=0'] : ['-d', 'ffi.enable=1'];
    $server = proc_open([PHP_BINARY, ...$options, '-d', 'ember.key_file=' . $key, '-d', 'ember.node=' . $node,
        '-S', $address, __FILE__], [2 => ['pipe', 'w']], $pipes);
    try {
        stream_set_timeout($pipes[2], 5);
        if (!str_contains((string) fgets($pipes[2]), 'Development Server')) {
            throw new RuntimeException("$mode: PHP server did not start");
        }
        $context = stream_context_create(['http' => ['timeout' => 5]]);
        if (file_get_contents("http://$address/checkout.php?transport=$mode", false, $context) !== 'queued') {
            throw new RuntimeException("$mode: failed to enqueue the request or span");
        }
    } finally {
        proc_terminate($server, 2); // SIGINT: normal CLI server shutdown, including the bounded producer flush
        fclose($pipes[2]);
        $status = proc_close($server);
    }
    if ($status !== 0) {
        throw new RuntimeException("$mode: PHP server shutdown failed ($status)");
    }
    echo "$mode: queued a request and span; verify receipt on the service node\n";
}
