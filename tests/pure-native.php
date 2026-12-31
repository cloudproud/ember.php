<?php
// The worker observes what the client's software shows, durations and paths exactly as the native library (Rust) does.
declare(strict_types=1);

use Ember\Access;
use Ember\Config;
use Ember\Http;
use Ember\NativeSender;
use Ember\Otlp;
use Ember\Protobuf as Pb;
use Ember\Pure\Queue;
use Ember\Pure\Worker;

require __DIR__ . '/support.php';
require __DIR__ . '/pure-statements.php';
if (isset($argv[2])) {
    require $argv[2];
}
if (!extension_loaded('ffi')) {
    echo "Skipped the comparison with the native library: it needs ffi\n";
    exit;
}

$ja4 = 't13d1516h2_8daaf6152771_02713d6af862';
$trace = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
$many = [];
for ($i = 0; $i < 32; ++$i) {
    $many["k$i"] = "v$i";
}
// Every submission holds the name of its case, by which what arrives is found again.
$http = static fn(string $name, array $server, array $pairs = [], int $duration = 0, ?string $route = null, int $status = 200): string
    => Http::submission($server + ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/a', 'REMOTE_ADDR' => '10.0.0.1',
        'SCRIPT_NAME' => '/index.php', 'HTTP_X_REQUEST_ID' => "[$name]", 'REQUEST_TIME_FLOAT' => 1735689600.5],
        new Config(trustedProxies: '10.0.0.0/8', ja4Header: 'Client-JA4'), str_repeat('ab', 16), '', null, 2, $route, '', $status,
        $pairs, $duration);
// A query and a body as a client can send them.
$posted = static fn(string $name, string $type, string $body, string $query = '', int $size = 0): string => Http::submission(['REQUEST_METHOD' => 'POST',
    'REQUEST_URI' => "/a?$query", 'REMOTE_ADDR' => '10.0.0.1', 'SCRIPT_NAME' => '/index.php', 'HTTP_X_REQUEST_ID' => "[$name]", 'CONTENT_TYPE' => $type,
    'REQUEST_TIME_FLOAT' => 1735689600.5], new Config(captureLimit: 200000), str_repeat('ab', 16), '', null, $size, null, $body, 200);
$fields = static fn(int $n): string => implode('&', array_map(static fn(int $i): string => "p$i=$i", range(1, $n)));
// What no SDK call makes: pairs the client refuses, twice the same key and a duration of more than a day.
$event = static fn(string $name, string $fields): string
    => "\x01" . Pb::bytes(1, fields(substr($http($name, []), 1))[1][0] . $fields);
$pair = static fn(string $key, string $value): string => Pb::pair(21, $key, $value);
$span = static fn(string $name, int $kind, string ...$attributes): string => "\x01" . Pb::bytes(4, Pb::bytes(1, Pb::bytes(2, Pb::bytes(2,
    Pb::bytes(1, str_repeat("\x01", 16)) . Pb::bytes(2, str_repeat("\x02", 8)) . Pb::str(5, "[$name]") . Pb::uint(6, $kind)
    . Pb::fixed64(7, 1735689600000000000) . Pb::fixed64(8, 1735689600100000000) . implode('', $attributes)))));
$attributes = static fn(array $attributes): string => Otlp::attributes(9, $attributes);

/** A request with the statements of a person of each dialect; PHP's own encoding of them. */
$access = new Access([]);
$access->person(['id' => 7, 'role' => 'assistant', 'active' => true, 'practice' => '018e8a56-45dd-78e1-b18b-c3d41584c76c']);
$access->row($access->statement('select * from letters where doctor_id=? and state in ($2, ?)', false, [7, 'draft', 'sent'], 1),
    ['id' => 12, 'doctor_id' => 7, 'state' => 'draft', 'body' => 'Dear colleague', 'read_at' => null, 'urgent' => false, 'token' => 'x1']);
$access->statement('update `letters` set state = :state where id = :id', true, ['state' => 'signed', 'id' => 12], 1);
$access->statement("insert into notes (letter_id, text) values (12, 'fine'), (13, null)", false, [], 2);
$access->statement('delete from drafts where id = $1', false, [5], 1);
$text = str_repeat("It''s long. ", 20);
$access->statement("update letters set state = E'signed', body = '$text', note = \$a\$$text\$a\$, name = E'\\'$text' where id = 12 -- it's", false, [], 1);
$access->statement("insert into letters (id, body, name, state, fee) values (14, '\\'$text', \"it's $text\", /*! 'draft' */, '12.50')", true, [], 1);
$access->row($access->statement('select * from letters where fee > ?', true, ['12.50'], 1), ['id' => '15', 'fee' => '-3.10', 'at' => '2026-12-31']);
$access->claim('sign', false, 'letters');
$access = Pb::bytes(23, $access->encode());

$cases = [
    'who did what' => [$event, $access],
    'the header names the agent' => [$http, ['HTTP_USER_AGENT' => 'curl/8.9.1']],
    'the service names it' => [$http, ['HTTP_USER_AGENT' => 'curl/8.9.1', 'HTTP_CLIENT_JA4' => $ja4],
        ['http.user_agent' => 'app/1', 'app.version' => '2', '7' => 'é'], 1500],
    'caller and duration' => [$http, ['HTTP_TRACEPARENT' => $trace], [], 86_400_000_000],
    'as many as count' => [$http, ['HTTP_USER_AGENT' => 'curl/8.9.1'], $many],
    'a scan' => [$http, ['REQUEST_URI' => '/%00/.env%0a/42%C2%85'], [], 5, '', 404],
    'malformed pairs' => [$event, $pair('App', 'x') . $pair('caller', 'x') . $pair('empty', '') . $pair('', 'x') . $pair("a\n", 'x')
        . $pair(str_repeat('k', 65), 'x') . $pair('long', str_repeat('x', 1025)) . $pair('redacted', '[redacted]')
        . $pair('b', str_repeat('x', 1024)) . $pair(str_repeat('k', 64), 'x') . Pb::uint(22, 86_400_000_001)],
    'keys twice' => [$event, $pair('a', '1') . $pair('a', '1') . $pair('b', '1') . $pair('b', '2') . $pair('b', '1')
        . $pair('http.user_agent', '1') . $pair('http.user_agent', '2')],
    'a server span' => [$span, 2, $attributes(['user_agent.original' => 'curl/8.9.1', 'ember.fingerprint.tls.ja4' => $ja4,
        'ember.fingerprint.n' => 7, 'ember.fingerprint.App' => 'x', 'ember.fingerprint.' => 'x'])],
    'its own agent first' => [$span, 2, $attributes(['user_agent.original' => 'curl/8.9.1',
        'ember.fingerprint.http.user_agent' => 'app/1'])],
    'span attributes twice' => [$span, 2, $attributes(['user_agent.original' => 'a', 'ember.fingerprint.a' => '1',
        'ember.fingerprint.b' => '1']), $attributes(['user_agent.original' => 'a', 'ember.fingerprint.a' => '1',
        'ember.fingerprint.b' => '2'])],
    'more attributes than are kept' => [$span, 2, $attributes(array_combine(array_map(static fn(int $i): string => "x.$i", range(1, 130)),
        range(1, 130))), $attributes(['ember.fingerprint.a' => '1'])],
    'control characters in names' => [$posted, 'application/json', '{"c\u0000":{"\u001b":1},"\u0085":[{"\u007f\u00a0":2}]}', 'a%00b=x%00y&%C2%85=1&c%0A=2'],
    'and in those of a form' => [$posted, 'application/x-www-form-urlencoded', 'a%00b=1&a%01b=2&%C2%9F=3'],
    'a full query and a body' => [$posted, 'application/json', '{"a":1,"b":[1,2]}', $fields(600), 5000],
    'a query that nearly fills it' => [$posted, 'application/json', '{"a":1,"b":[1,2],"c":{"d":3}}', $fields(505), 5000],
    'a full body' => [$posted, 'application/json', json_encode(array_fill(0, 32, array_fill_keys(range('a', 'z'), [1, 'x']))), 'limit=10&page=2', 5000],
    'a full form' => [$posted, 'application/x-www-form-urlencoded', $fields(700), 'limit=10', 5000],
    'a full query without a body' => [$posted, '', '', $fields(600), 5000],
    'a statement for a database like MySQL' => [$span, 3, $attributes(['db.system.name' => 'tidb', 'db.query.text' => 'select "a\\" b", `x` from t where token = "hunter2" # it\'s'])],
    'a client span' => [$span, 3, $attributes(['user_agent.original' => 'curl/8.9.1', 'ember.fingerprint.a' => '1'])],
];
foreach ($cases as $name => $case) {
    $cases[$name] = array_shift($case)($name, ...$case);
}
$edge = new Edge();
$queue = sys_get_temp_dir() . '/ember-parity-' . bin2hex(random_bytes(8));
mkdir($queue, 0700);
$found = [];
/** What arrived at the edge for each of $count cases: the observation and the evidence. */
$arrived = static function (string $by, int $count) use ($edge): array {
    $evidence = $edge->evidence($count);
    check(count($evidence) === $count, "$by sent " . count($evidence) . ' items');
    $out = [];
    foreach ($evidence as $i => $sealed) {
        preg_match('/\[([A-Za-z0-9 ]+)]/', $sealed, $name);
        $sealed = fields($sealed);
        if (isset($sealed[21])) {
            $sealed[21] = pairs($sealed[21]); // an empty key may be encoded or left out
        }
        $out[$name[1]] = ['observed' => fields($edge->observed[$i]), 'sealed' => $sealed];
    }
    return $out;
};
try {
    foreach (['', 'fingerprint, span.ember.fingerprint.*', 'fingerprint.*, !fingerprint.app.*, header.user-agent, access.letters.state, access.who.role'] as $rules) {
        $native = new NativeSender(new Config(keyFile: $edge->keyFile, node: 'shop', nativeLibrary: $argv[1], redact: $rules));
        $worker = new Worker($queue, $edge->keyFile, 'shop', redact: $rules);
        $worker->prepare();
        foreach ($cases as $name => $submission) {
            check($native->push($submission), "$name: the native library refused it");
        }
        $wanted = $arrived('The native library', count($cases));
        check(isset($wanted['who did what']['observed'][24]) && !isset($wanted['who did what']['sealed'][23]), 'Access of the native library');
        foreach ($cases as $name => $submission) {
            check(Queue::push($queue, $submission, str_repeat('ab', 16)), "$name: queue");
        }
        check($worker->runOnce()['reason'] === 'ok', 'The worker did not deliver');
        foreach ($arrived('The worker', count($cases)) as $name => $got) {
            // The queue stamps spans with their request, which the native library learns from signals.
            unset($got['observed'][19]);
            foreach ($got as $what => $fields) {
                foreach ($wanted[$name][$what] + $fields as $tag => $_) {
                    check(($fields[$tag] ?? null) === ($wanted[$name][$what][$tag] ?? null), "$name under '$rules': $what field $tag");
                }
            }
            $found[$rules][$name] = array_column(pairs($got['observed'][22] ?? $got['observed'][29] ?? []), 0);
        }
    }

    // What both read in statements that nobody wrote, with rules and an identity key too.
    file_put_contents("$queue-identity", str_repeat('k', 32));
    chmod("$queue-identity", 0600);
    $made = $observed = 0;
    foreach ([['', ''], ['access.*.diagnosis, access.who.role, access.*.*_id', ''], ['', "$queue-identity"],
        ['access.letters, !access.letters.id, access.who.*, !access.who.id', "$queue-identity"]] as $run => [$rules, $identity]) {
        $native = new NativeSender(new Config(keyFile: $edge->keyFile, node: 'shop', nativeLibrary: $argv[1], redact: $rules, identityKeyFile: $identity));
        $worker = new Worker($queue, $edge->keyFile, 'shop', redact: $rules, identityKeyFile: $identity);
        $statements = new Statements($run);
        for ($batch = 0; $batch < 3; ++$batch) {
            $requests = $accesses = [];
            for ($i = 0; $i < 50; ++$i) {
                $accesses["$i"] = $statements->access();
                $made += count($accesses["$i"]['statements']);
                $requests["$i"] = $event("$i", Pb::bytes(23, encoded($accesses["$i"])));
                check($native->push($requests["$i"]), 'The native library refused what was made');
            }
            $wanted = $arrived('The native library', 50);
            foreach ($requests as $request) {
                check(Queue::push($queue, $request, str_repeat('ab', 16)), 'The queue refused what was made');
            }
            check($worker->runOnce()['reason'] === 'ok', 'The worker did not deliver what was made');
            foreach ($arrived('The worker', 50) as $name => $got) {
                $observed += count(fields($wanted[$name]['observed'][24][0] ?? '')[2] ?? []);
                check(($got['observed'][24] ?? null) === ($wanted[$name]['observed'][24] ?? null),
                    "Another observation under '$rules' of " . json_encode($accesses[$name], JSON_UNESCAPED_UNICODE));
                check(!isset($got['sealed'][23]) && !isset($wanted[$name]['sealed'][23]), 'Access was sealed');
            }
        }
    }
    check($observed > $made / 2, "Only $observed observations of $made statements");
} finally {
    array_map('unlink', [...glob("$queue/*"), ...glob("$queue-identity")]);
    rmdir($queue);
}
[$all, $none, $some] = array_values($found);
check($all['the service names it'] === ['7', 'app.version', 'http.user_agent', 'tls.ja4'] && $all['a server span'] === ['http.user_agent',
    'tls.ja4'] && $all['a client span'] === [], 'The pairs that count');
check($none['the service names it'] === [] && $none['a server span'] === ['http.user_agent']
    && $some['the service names it'] === ['app.version'], 'Rules leave pairs out');
echo 'Verified ', count($cases), " observations against the native library, also with redaction, and those of $made made statements, on PHP ", PHP_VERSION, "\n";
