<?php

declare(strict_types=1);

use Ember\Config;
use Ember\Http;
use Ember\Pure\Queue;
use Ember\Pure\Worker;

$start = hrtime(true);
require dirname(__DIR__, 2) . '/autoload.php';
require __DIR__ . '/Direct.php';
if ($autoload = getenv('PURE_AUTOLOAD')) {
    require $autoload;
}
$dir = getenv('BENCH_DIR');
$key = "$dir/service.key";
$queue = "$dir/queue";
if (PHP_SAPI === 'cli') {
    $worker = new Worker($queue, $key, 'scheduled');
    if ($argv[1] === 'prepare') {
        $worker->prepare();
        if (Direct::finish($key, 'direct', '') !== 'unsupported') {
            throw new RuntimeException('Non-FPM delivery');
        }
    } else {
        $at = hrtime(true);
        $result = $worker->runOnce(maxItems: 256);
        echo json_encode($result + ['ms' => (hrtime(true) - $at) / 1e6]);
    }
    exit;
}
if (!isset($_SERVER['BENCH_MODE'])) {
    http_response_code(404);
    exit;
}
$mode = $_SERVER['BENCH_MODE'];
// A fixed 5 ms of service work; identical request and response bytes in every arm.
usleep(5000);
$body = "order accepted\n";
header('Content-Type: text/plain');
echo $body;
$result = 'off';
if ($mode !== 'off') {
    $request = bin2hex(random_bytes(16));
    $event = Http::submission($_SERVER, new Config(), $request, '', null, strlen($body));
    if ($mode === 'queue') {
        $result = Queue::push($queue, $event, $request) ? 'queued' : 'drop';
    }
}
if ($mode === 'direct') {
    $result = Direct::finish($key, 'direct', $event);
} else {
    fastcgi_finish_request();
}
$elapsed = (hrtime(true) - $start) / 1e6;
// Separate completion channel: FCGI_END_REQUEST already went to the caller.
$stats = stream_socket_client("udg://$dir/done");
fwrite($stats, "$result $elapsed");
