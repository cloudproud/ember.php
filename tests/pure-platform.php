<?php
// The standalone edge signer and connection-key codec must agree with the other producers, without Composer.
declare(strict_types=1);

use Ember\Config;
use Ember\Http;
use Ember\Protobuf as Pb;
use Ember\Pure\ConnectionKey;
use Ember\Pure\SigningKey;
use Ember\Pure\Worker;
use Ember\Pure\Queue;

require __DIR__ . '/../autoload.php';
$vectors = $argv[1] . '/vectors';

function check(bool $condition, string $case): void
{
    if (!$condition) {
        throw new RuntimeException("Pure platform: $case");
    }
}

$keys = json_decode(file_get_contents("$vectors/keys.json"), true, flags: JSON_THROW_ON_ERROR);
foreach ($keys['valid'] as $case) {
    $name = $case['name'];
    $key = ConnectionKey::decode(" \n\t" . $case['text'] . "\r\n ");
    check($key->url === $case['platform_url'] && $key->credential === $case['credential']
        && $key->tokenFile === ($case['token_file'] ?? null), "$name fields");
    check($key->encode() === $case['text'], "$name round trip");
    if (isset($case['enrollment_seed'])) {
        $seed = hex2bin($case['enrollment_seed']);
        $signer = new SigningKey($seed);
        check(bin2hex($signer->public) === $case['enrollment_public_key'], "$name public key");
        check($key->queueSeed('shop') === hash_hkdf('sha256', $seed, 32, "ember/v1/php/local-queue\0shop")
            && $key->queueSeed('shop') !== $key->queueSeed('other'), "$name queue separation");
        check(!str_contains(print_r([$key, $signer], true), $seed), "$name debug output");
    } else {
        try {
            $key->queueSeed('shop');
            throw new LogicException("$name: federated token must not seed the queue");
        } catch (RuntimeException) {
        }
    }
}

function keyText(string $fields): string
{
    return 'emberkey1_' . sodium_bin2base64($fields . hash('crc32b', $fields, true), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
}

$base = Pb::str(1, 'https://ember.example.org') . Pb::bytes(2, str_repeat('a', 16));
$keys['invalid'][] = ['name' => 'two enrollment methods',
    'text' => keyText($base . Pb::bytes(3, random_bytes(32)) . Pb::bytes(4, ''))];
$keys['invalid'][] = ['name' => 'duplicate URL', 'text' => keyText($base . Pb::str(1, 'http://127.0.0.1') . Pb::bytes(4, ''))];
foreach ($keys['invalid'] as $case) {
    try {
        ConnectionKey::decode($case['text']);
        throw new LogicException('Accepted invalid connection key: ' . $case['name']);
    } catch (RuntimeException $error) {
        check(!str_contains((string) $error, 'emberkey1_'), 'error must not quote credentials');
    }
}

$signatures = json_decode(file_get_contents("$vectors/signatures.json"), true, flags: JSON_THROW_ON_ERROR);
foreach ($signatures['cases'] as $case) {
    if ($case['method'] !== 'POST') {
        continue;
    }
    $signer = new SigningKey(hex2bin($case['seed']));
    $body = hex2bin($case['body_hex']);
    $headers = $signer->headers($case['path'], $body, $case['keyid'], $case['created'], $case['headers']['idempotency-key'] ?? null);
    $expected = $case['expect'];
    check(bin2hex($signer->public) === $case['public_key'] && $headers === [
        'Content-Digest: ' . $expected['content-digest'],
        'Signature-Input: ' . $expected['signature-input'],
        'Signature: ' . $expected['signature'],
    ], $case['name']);
    check(sodium_crypto_sign_verify_detached(base64_decode(substr($expected['signature'], 6, -1), true),
        $expected['signature_base'], $signer->public), $case['name'] . ' signature base');
}

echo "Pure PHP connection keys and request signatures passed\n";

if ($composer = getenv('PURE_AUTOLOAD')) {
    require $composer;
}
check(!Worker::missing(), 'Missing dependencies: ' . implode(', ', Worker::missing()));

foreach (['skew' => '401 201 204', 'unchanged' => '401', 'moving' => '401 401'] as $case => $expected) {
    $root = sys_get_temp_dir() . '/ember-clock-' . bin2hex(random_bytes(6));
    $queue = "$root/queue";
    mkdir($root, 0700);
    mkdir($queue, 0700);
    $server = proc_open([PHP_BINARY, __DIR__ . '/clock-server.php', $case], [1 => ['pipe', 'w']], $pipes);
    try {
        $url = trim(fgets($pipes[1]));
        check(str_starts_with($url, 'http://127.0.0.1:'), "$case clock server");
        file_put_contents("$root/key", keyText(Pb::str(1, $url) . Pb::bytes(2, random_bytes(16))
            . Pb::bytes(3, random_bytes(32))));
        $worker = new Worker($queue, "$root/key", 'shop');
        $worker->prepare();
        $request = bin2hex(random_bytes(16));
        $http = Http::submission(['REQUEST_URI' => '/', 'REQUEST_METHOD' => 'GET', 'REQUEST_TIME_FLOAT' => microtime(true)],
            new Config(service: 'shop'), $request, '', '', 0);
        check(Queue::push($queue, $http, $request), "$case enqueue");
        $result = $worker->runOnce();
        stream_set_blocking($pipes[1], false);
        check(trim(stream_get_contents($pipes[1])) === $expected, "$case enrollment attempts");
        $accepted = (int) ($case === 'skew');
        check($result['accepted'] === $accepted && $result['dropped'] === 1 - $accepted
            && $result['reason'] === ($accepted ? 'ok' : 'registration'), "$case scheduled delivery");
    } finally {
        proc_terminate($server);
        fclose($pipes[1]);
        proc_close($server);
        foreach (glob("$queue/*") as $file) {
            unlink($file);
        }
        rmdir($queue);
        unlink("$root/key");
        rmdir($root);
    }
}
echo "Pure PHP enrollment clock retries passed\n";
