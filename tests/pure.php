<?php

declare(strict_types=1);

use Ember\Client;
use Ember\Config;
use Ember\Http;
use Ember\Protobuf as Pb;
use Ember\Pure\Queue;
use Ember\Pure\Worker;

require __DIR__ . '/../autoload.php';
if (isset($argv[2])) {
    require $argv[2];
}
function expect(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}
expect(!Worker::missing(), 'Missing dependencies: ' . implode(', ', Worker::missing()));
$root = sys_get_temp_dir() . '/ember-test-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$queue = $root . '/queue';
mkdir($queue, 0700);
$keyFile = $root . '/key';
$log = $root . '/result';
$marker = 'private-test-marker';
$receiver = proc_open([$argv[1], $keyFile, $log, $marker], [], $pipes);
try {
    for ($i = 0; $i < 300 && !is_file($keyFile) && proc_get_status($receiver)['running']; ++$i) {
        usleep(10000);
    }
    expect(is_file($keyFile), 'Receiver failed to provision test connection');
    $worker = new Worker($queue, $keyFile, 'shop');
    $worker->prepare();
    expect($worker->runOnce()['reason'] === 'empty' && Worker::lastSuccess($queue) === null, 'Empty queue');
    expect(filesize($log) === 0, 'Empty queue must not register');
    $config = new Config(service: 'shop', phpQueue: $queue);
    $client = new Client($config);
    expect($client->backend() === 'php', 'Pure PHP opt-in');
    $client->start();
    $request = $client->requestId();
    $client->tracer()->startSpan('checkout.load', attributes: ['test' => $marker, 'count' => 12])->end();
    $client->flush();
    $client->databaseConnection(91, 'DB.Example.:3306');
    $submission = Http::submission(['REQUEST_URI' => '/index.php?item=' . $marker,
        'REQUEST_METHOD' => 'GET', 'REQUEST_TIME_FLOAT' => microtime(true), 'HTTP_AUTHORIZATION' => $marker],
        $config, $request, $marker, $marker, 42);
    expect(Queue::push($queue, $submission, $request), 'Queue HTTP');
    $client->finish();
    expect(Client::stats()['sent'] === 1 && !Client::stats()['dropped'], 'Only the span should be queued');
    $occupied = 0;
    foreach (glob($queue . '/*') as $path) {
        $contents = file_get_contents($path);
        expect(!str_contains($contents, $marker) && !str_contains($contents, $request), 'Plaintext persisted');
        if (ctype_digit(basename($path)) && $contents !== '') {
            ++$occupied;
        }
    }
    expect($occupied === 2, 'Expected one encrypted slot per HTTP event and span export');
    unlink($queue . '/worker');
    expect($worker->runOnce()['reason'] === 'configuration', 'Missing worker state reported as contention');
    symlink($queue . '/0', $queue . '/worker');
    expect($worker->runOnce()['reason'] === 'configuration', 'Linked worker state accepted');
    try {
        $worker->prepare();
        throw new LogicException('Preparation accepted linked worker state');
    } catch (RuntimeException $e) {
        unlink($queue . '/worker');
    }
    $worker->prepare();
    expect(is_file($queue . '/worker'), 'Preparation did not restore worker state');
    // An existing queue with only a fingerprint must retain its pending messages during setup.
    unlink($queue . '/public');
    $other = new Worker($queue, $keyFile, 'other');
    try {
        $other->prepare();
        throw new LogicException('A different node took over the queue');
    } catch (RuntimeException $e) {
        expect(!file_exists($queue . '/public'), 'Wrong node published a queue key');
    }
    $worker->prepare();
    $worker->prepare();
    expect($other->runOnce()['reason'] === 'configuration', 'Wrong worker consumed pending items');
    $lock = Queue::lock($queue . '/worker');
    expect($worker->runOnce()['reason'] === 'busy', 'Concurrent worker lock');
    fclose($lock);
    expect($worker->runOnce(maxBytes: 1)['accepted'] === 0, 'Byte budget exceeded');
    $worker = new Worker($queue, $keyFile, 'shop'); // independently scheduled drain
    $first = $worker->runOnce(maxItems: 1);
    $rest = $worker->runOnce();
    expect($first['accepted'] === 1 && $rest['accepted'] === 1 && $rest['lastSuccess'] > 0,
        'Delivery failed: ' . $first['reason'] . ', ' . $rest['reason']);
    expect($worker->runOnce()['reason'] === 'empty', 'Queue not drained');
    // A connection ID may already have been reused by the time the worker sees this queued signal.
    $binding = Pb::uint(1, 3) . Pb::str(2, $request) . Pb::uint(3, 91) . Pb::str(4, 'db.example:3306');
    expect(Queue::push($queue, "\x01" . Pb::bytes(3, $binding), $request), 'Queue existing connection signal');
    $bad = $worker->runOnce();
    expect($bad['reason'] === 'invalid' && $bad['dropped'] === 1 && !$bad['accepted'], 'Delayed binding delivered');
    expect(Worker::lastSuccess($queue) === $rest['lastSuccess'], 'Missing credential-free queue acknowledgement');
    $lock = Queue::lock($queue . '/worker');
    expect(Worker::lastSuccess($queue) === null, 'Health check blocked or returned a partial acknowledgement');
    fclose($lock);
    for ($i = 0; $i < 100; ++$i) {
        $lines = array_map('trim', file($log));
        if (count($lines) >= 3) {
            break;
        }
        usleep(10000);
    }
    sort($lines);
    expect($lines === ['event shop http', 'registration shop service', 'span shop'], 'Signed capture counts');
    file_put_contents($queue . '/0', 'incomplete');
    $bad = $worker->runOnce();
    expect($bad['dropped'] === 1 && !$bad['accepted'] && $bad['reason'] === 'invalid', 'Corrupt ciphertext');
    $reject = static function (string $why) use ($config, $queue): void {
        $before = Client::stats()['dropped'];
        $client = new Client($config);
        $client->start();
        $client->tracer()->startSpan('drop')->end();
        $client->finish();
        expect($client->backend() === 'php' && Client::stats()['dropped'] === $before + 1
            && Worker::lastSuccess($queue) === null, $why);
    };
    $public = $queue . '/public';
    chmod($public, 0600);
    $reject('Writable queue key');
    unlink($public);
    $reject('Missing queue key');
    symlink($queue . '/identity', $public);
    $reject('Symlinked queue key');
    unlink($public);
    file_put_contents($public, bin2hex(random_bytes(32)));
    chmod($public, 0400);
    $reject('Substituted queue key');
    unlink($public);
    $worker->prepare();
    chmod($queue, 0755);
    $reject('Public queue directory');
    chmod($queue, 0700);
    expect(Worker::lastSuccess($queue) === $rest['lastSuccess'], 'Repair lost the acknowledgement');
    $before = Client::stats()['dropped'];
    for ($i = 0; $i < Queue::SLOTS; ++$i) {
        file_put_contents("$queue/$i", 'filled');
    }
    $client = new Client($config);
    $client->start();
    $client->tracer()->startSpan('drop')->end();
    $client->finish();
    expect(Client::stats()['dropped'] === $before + 1 && Client::stats()['sent'] === 1, 'Full queue must drop');
    expect(proc_get_status($receiver)['running'], 'Receiver rejected plaintext or invalid capture');
    echo 'Verified pure PHP ', PHP_VERSION, ': worker repair, budgets, overlap, full/corrupt queue, HTTP, spans and binding rejection', "\n";
} finally {
    proc_terminate($receiver);
    proc_close($receiver);
    foreach (glob($queue . '/*') as $file) {
        unlink($file);
    }
    rmdir($queue);
    foreach (glob($root . '/*') as $file) {
        unlink($file);
    }
    rmdir($root);
}
