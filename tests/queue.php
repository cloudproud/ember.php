<?php
// A drain takes as many full traces as one batch may hold, never more, and leaves the rest queued.
declare(strict_types=1);

use Ember\Client;
use Ember\Config;
use Ember\Protobuf as Pb;
use Ember\Pure\Producer;
use Ember\Pure\Queue;
use Ember\Span;

require __DIR__ . '/support.php';
if (isset($argv[1])) {
    require $argv[1];
}

$dir = sys_get_temp_dir() . '/ember-queue-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
    $pair = sodium_crypto_box_keypair();
    Queue::prepare($dir, sodium_crypto_box_publickey($pair));
    for ($trace = 0; $trace < 12; ++$trace) {
        $client = new Client(new Config(phpQueue: $dir));
        $client->startScope();
        $tracer = $client->tracer();
        $job = $tracer->startSpan('job', Span::KIND_CONSUMER, ['ember.job' => 'job']);
        for ($i = 1; $i < 512; ++$i) {
            $tracer->startSpan('step')->end();
        }
        $job->end();
        $client->finish();
    }
    check(Client::stats() === ['sent' => 12, 'dropped' => 0, 'spans_dropped' => 0], 'Queueing full traces');

    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 3072]);
    $producer = new Producer(Pb::str(1, '018e8a56-45dd-78e1-b18b-c3d41584c76c')
        . Pb::str(2, '018e8a56-45dd-78e1-b18b-c3d41584c76b') . Pb::bytes(3, random_bytes(32))
        . Pb::str(4, openssl_pkey_get_details($key)['key']) . Pb::uint(5, 1));
    $jobs = $total = 0;
    for ($drain = 0; $drain < 4 && $total < 12 * 512; ++$drain) {
        $dropped = 0;
        $items = Queue::take($dir, $pair, 64, 1 << 20, PHP_INT_MAX, $dropped);
        $batch = implode('', array_map(static fn($item) => Pb::bytes(1, $item), $items));
        check($items !== [] && $dropped === 0, 'A drain made no progress');
        $sealed = fields($producer->seal($batch, $dropped));
        check($dropped === 0, 'The producer refused a trace the drain took');
        $spans = count($sealed[12]);
        check($spans === 512 * count($items) && $spans <= Queue::MAX_BATCH, "$spans spans in one batch");
        $total += $spans;
        foreach ($sealed[12] as $span) {
            foreach (fields(fields($span)[2][0])[15] ?? [] as $attribute) {
                $attribute = fields($attribute);
                $jobs += (int) ($attribute[1][0] === 'ember.job' && ($attribute[2][0] ?? '') === 'job');
            }
        }
    }
    check($total === 12 * 512 && $jobs === 12, "$total spans and $jobs readable job names delivered");
} finally {
    array_map('unlink', glob($dir . '/*'));
    rmdir($dir);
}
echo 'Verified drain batches on PHP ', PHP_VERSION, ": $drain drains for 12 full traces\n";
