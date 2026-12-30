<?php
// The native library applies the redaction settings the SDK hands it. PHP 7.4 and later, with FFI.
declare(strict_types=1);

use Ember\Client;
use Ember\Config;

require __DIR__ . '/support.php';

if (!extension_loaded('ffi') || !extension_loaded('sodium')) {
    echo "Skipped native delivery: it needs ffi and sodium\n";
    exit;
}
$glibc = FFI::cdef('const char *gnu_get_libc_version(void);')->gnu_get_libc_version();
if (version_compare($glibc, '2.34', '<')) {
    echo "Skipped native delivery: the library needs glibc 2.34, this system has $glibc\n";
    exit;
}
$edge = new Edge();
$secret = bin2hex(random_bytes(16));
$identity = tempnam(sys_get_temp_dir(), 'ember');
$log = tempnam(sys_get_temp_dir(), 'ember');
file_put_contents($identity, " $secret\n");
ini_set('error_log', $log);
foreach (redactionCases() as $name => $case) {
    sendRedactionCase(new Client(new Config('', 65536, [], true, 'shop', '', $edge->keyFile, 'shop', $argv[1], '', '',
        $case[0])), $case);
    checkRedactionCase($name, $case, $edge->evidence(2));
}
$request = static function (string $redact, string $identityKeyFile) use ($edge, $argv): void {
    $client = new Client(new Config('', 65536, [], true, 'shop', '', $edge->keyFile, 'shop', $argv[1], '', '', $redact,
        $identityKeyFile));
    check($client->backend() === 'native', 'Native transport');
    $client->startScope();
    $client->setPrincipal('u-1');
    $client->finishHttp(['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/a?q=shoes&limit=10&token=hunter2',
        'SCRIPT_NAME' => '/index.php', 'REQUEST_TIME_FLOAT' => microtime(true)], '', 200, 2);
};
try {
    $request('query.q', $identity);
    [$event] = $edge->evidence(1) + [null];
    check($event !== null, 'Nothing was delivered');
    foreach (['shoes', 'hunter2', 'u-1'] as $value) {
        check(strpos($event, $value) === false, "$value left the producer");
    }
    check(strpos($event, '[redacted]') !== false && strpos($event, hash_hmac('sha256', 'user:u-1', $secret)) !== false
        && strpos($event, 'limit') !== false, 'Redacted evidence');
    check(file_get_contents($log) === '', 'Valid settings were logged');

    // Who did what with which records: names and forms arrive, and no value does.
    $client = new Client(new Config('', 65536, [], true, 'shop', '', $edge->keyFile, 'shop', $argv[1], '', '', 'access.letters.kind'));
    $client->startScope();
    $client->setPerson(['id' => 90210417, 'role' => 'assistant-role', 'practice' => '018e8a56-45dd-78e1-b18b-c3d41584c76c']);
    $client->statement('select * from letters where doctor_id = ?', [90210417], 1, [['id' => 80310529, 'doctor_id' => 90210417,
        'state' => 'draft-state', 'kind' => 'referral-kind', 'body' => 'Dear colleague']], false);
    $client->finishHttp(['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/letters', 'SCRIPT_NAME' => '/index.php',
        'REQUEST_TIME_FLOAT' => microtime(true)], '', 200, 2);
    [$event] = $edge->evidence(1) + [null];
    check($event !== null && !isset(fields($event)[23]), 'The evidence holds what the database answered');
    $access = fields(fields($edge->observed[0])[24][0] ?? '');
    $touched = fields($access[2][0] ?? '');
    $forms = array_map(static function (string $value): int {
        return fields($value)[1][0];
    }, $touched[6] ?? []);
    $cells = array_map('ord', str_split($touched[7][0] ?? '')); // places in the forms, from 1
    $got = [];
    foreach ($touched[4] ?? [] as $i => $column) {
        $got[$column] = $forms[$cells[$i] - 1] ?? 0;
    }
    ksort($got);
    // 4 is a word, 5 a number, 7 something: a long text, or what a rule hides.
    check($touched[1] === [1] && $touched[2] === ['letters'] && $touched[3] === [1]
        && $got === ['body' => 7, 'doctor_id' => 5, 'id' => 5, 'kind' => 7, 'state' => 4], 'What was read: ' . json_encode([$touched[2] ?? null, $got]));
    check(array_map(static function (string $trait): string {
        return fields($trait)[1][0];
    }, $access[1]) === ['id', 'role', 'practice'], 'Who it was');
    foreach (['90210417', Ember\Protobuf::varint(90210417), Ember\Protobuf::varint(2 * 90210417), 'assistant-role', '018e8a56-45dd-78e1-b18b-c3d41584c76c', '80310529',
        Ember\Protobuf::varint(80310529), Ember\Protobuf::varint(2 * 80310529), 'draft-state', 'referral-kind', 'Dear colleague', 'select * from'] as $value) {
        check(strpos($edge->received . $edge->observed[0] . $event, $value) === false, bin2hex($value) . ' left the host');
    }

    $sent = Client::stats()['sent'];
    $request('query.private, !', '');
    $request('', 'relative/identity');
    check(Client::stats()['sent'] === $sent && $edge->evidence(1, 1) === [], 'Invalid redaction must send nothing');
    $lines = file($log);
    check(count($lines) === 1 && strpos($lines[0], 'ember.redact') !== false && strpos($lines[0], 'private') === false,
        'Expected one log line that names the settings');
} finally {
    unlink($identity);
    unlink($log);
}
echo 'Verified native redaction on PHP ', PHP_VERSION, "\n";
