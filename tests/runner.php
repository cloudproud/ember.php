<?php
/*
 * Runs the PHP sensor's tests inside the image the Dockerfile's `build` stage makes (see tests/run.sh): the vectors
 * of proto/vectors/php-http.json and php.json against Apache with mod_php, and the failure modes. Submissions are
 * received by `ember listen`. Run with `php -n` so the sensor under test is not loaded into the runner.
 *
 *   php -n runner.php ext VECTORS...  the extension
 *   php -n runner.php sdk VECTORS...  the SDK through auto_prepend_file (sdk/bootstrap.php)
 *   php -n runner.php traces          the SDK's spans, decoded by tests/otlp.py, and its mysqli wrapper
 *   php -n runner.php failures        missing, refusing and full sockets; ember.enabled=0
 *   php -n runner.php standalone      packaged producer, sealed HTTP, spans, worker reuse, fork and failure paths
 *   php -n runner.php actor           ember.actor's strategies, ember_set_actor() and the cap, extension and SDK
 *   php -n runner.php databases       the database connection signals against MariaDB and PostgreSQL
 */

const DOCROOT = '/var/www/html';
const SOCKET = '/run/ember/ember.sock';
const INI = '/usr/local/etc/php/conf.d/zz-ember-test.ini';
const OUT = '/tmp/ember-listen.jsonl';
const SDK = '/opt/ember/sdk/bootstrap.php';
const BASE_INI = [
    'display_errors' => '1', // anything the sensor prints changes response.size
    'error_reporting' => '-1',
    'opcache.enable' => '0',
    'opcache.enable_cli' => '0',
    'opcache.file_update_protection' => '0', // files the vectors just wrote are cached at once
    'opcache.revalidate_freq' => '0',
];

$failures = 0;

function fail(string $name, string $why): void
{
    global $failures;
    $failures++;
    echo "FAIL  $name\n      $why\n";
}

function pass(string $name): void
{
    echo "ok    $name\n";
}

// ---- processes ---------------------------------------------------------------------------------------------------

function sh(string $cmd): string
{
    exec($cmd . ' 2>&1', $out, $code);
    if ($code !== 0) {
        throw new RuntimeException("$cmd: exit $code: " . implode("\n", $out));
    }
    return implode("\n", $out);
}

/** @var resource|null */
$listener = null;

function listen(): void
{
    global $listener;
    stop_listening();
    @unlink(SOCKET);
    $listener = proc_open(['ember', 'listen', SOCKET], [1 => ['file', OUT, 'w'], 2 => ['file', '/tmp/ember-listen.err', 'w']], $pipes);
    for ($i = 0; $i < 100 && !file_exists(SOCKET); $i++) {
        usleep(20000);
    }
    if (!file_exists(SOCKET)) {
        throw new RuntimeException('ember listen did not bind ' . SOCKET . ': ' . file_get_contents('/tmp/ember-listen.err'));
    }
}

function stop_listening(): void
{
    global $listener;
    if ($listener) {
        proc_terminate($listener, 9);
        proc_close($listener);
        $listener = null;
    }
}

/** Starts tests/mysql.php on 127.0.0.1:3306 for a vector with `database`; returns its process. */
function start_database()
{
    $p = proc_open(['php', '-n', __DIR__ . '/mysql.php', '3306'], [1 => ['pipe', 'w'],
        2 => ['file', '/tmp/ember-mysql.err', 'w']], $pipes);
    // a probe would be a connection: it says when it listens
    if (fgets($pipes[1]) !== "listening\n") {
        throw new RuntimeException('mysql.php did not listen: ' . file_get_contents('/tmp/ember-mysql.err'));
    }
    fclose($pipes[1]);
    return $p;
}

function stop_database($p): void
{
    if ($p) {
        proc_terminate($p, 9);
        proc_close($p);
    }
}

function listener_pid(): int
{
    global $listener;
    return proc_get_status($listener)['pid'];
}

function write_ini(string $mode, array $ini): void
{
    $lines = $mode === 'ext' ? ['extension=ember'] : ['auto_prepend_file=' . SDK];
    foreach (array_merge(BASE_INI, $ini) as $k => $v) {
        $lines[] = "$k=\"$v\"";
    }
    file_put_contents(INI, implode("\n", $lines) . "\n");
}

function apache_running(): bool
{
    $s = @stream_socket_client('tcp://127.0.0.1:80', $errno, $errstr, 0.2);
    if ($s) {
        fclose($s);
        return true;
    }
    return false;
}

function restart_apache(): void
{
    exec('apache2ctl -k stop 2>/dev/null');
    for ($i = 0; $i < 200 && (apache_running() || file_exists('/var/run/apache2/apache2.pid')); $i++) {
        usleep(50000);
    }
    sh('apache2ctl -k start');
    for ($i = 0; $i < 200 && !apache_running(); $i++) {
        usleep(50000);
    }
    if (!apache_running()) {
        throw new RuntimeException('apache did not start: ' . shell_exec('tail -5 /var/log/apache2/error.log'));
    }
}

// ---- HTTP --------------------------------------------------------------------------------------------------------

/** Vector strings are byte strings: each character (U+0000-U+00FF) is one byte. */
function bytes(string $s): string
{
    $out = '';
    foreach (preg_split('//u', $s, -1, PREG_SPLIT_NO_EMPTY) as $c) {
        $cp = strlen($c) === 1 ? ord($c) : ((ord($c[0]) & 0x1f) << 6 | (ord($c[1]) & 0x3f));
        if (strlen($c) > 2 || $cp > 0xff) {
            throw new RuntimeException('request strings hold bytes (U+0000-U+00FF) only');
        }
        $out .= chr($cp);
    }
    return $out;
}

/** Sends a vector's request over loopback and returns [status, body]. */
function request(array $r): array
{
    $body = bytes($r['body'] ?? '') ;
    if (isset($r['body_repeat'])) {
        $body = str_repeat($body, $r['body_repeat']);
    }
    $raw = bytes($r['method']) . ' ' . bytes($r['target']) . " HTTP/1.1\r\n";
    $chunked = false;
    foreach ($r['headers'] as [$name, $value]) {
        $raw .= bytes($name) . ': ' . bytes($value) . "\r\n";
        $chunked = $chunked || (strtolower($name) === 'transfer-encoding' && $value === 'chunked');
    }
    $raw .= "\r\n" . ($chunked ? ($body === '' ? '' : dechex(strlen($body)) . "\r\n$body\r\n") . "0\r\n\r\n" : $body);
    $addr = $r['remote_addr'] ?? '127.0.0.1';
    $s = @stream_socket_client(strpos($addr, ':') !== false ? "tcp://[$addr]:80" : "tcp://$addr:80", $errno, $err, 5);
    if (!$s) {
        throw new RuntimeException("connect $addr: $err");
    }
    stream_set_timeout($s, 10);
    fwrite($s, $raw);
    $head = '';
    while (!str_contains($head, "\r\n\r\n")) {
        $byte = fread($s, 1);
        if ($byte === false || $byte === '') {
            throw new RuntimeException('worker closed the connection or timed out before responding');
        }
        $head .= $byte;
    }
    [$head] = explode("\r\n\r\n", $head, 2);
    $lines = explode("\r\n", $head);
    $status = (int) explode(' ', $lines[0])[1];
    $headers = [];
    foreach (array_slice($lines, 1) as $l) {
        [$k, $v] = explode(':', $l, 2);
        $headers[strtolower(trim($k))] = trim($v);
    }
    $out = '';
    if (($headers['transfer-encoding'] ?? '') === 'chunked') {
        while (true) {
            $len = hexdec(trim(fgets($s)));
            if ($len === 0) {
                fgets($s);
                break;
            }
            $out .= stream_get_contents($s, $len);
            fgets($s);
        }
    } elseif (isset($headers['content-length'])) {
        $out = $headers['content-length'] > 0 ? stream_get_contents($s, (int) $headers['content-length']) : '';
    } else {
        $out = stream_get_contents($s);
    }
    fclose($s);
    return [$status, $out];
}

// ---- submissions -------------------------------------------------------------------------------------------------

function lines(): array
{
    clearstatcache();
    $c = @file_get_contents(OUT);
    return $c === '' || $c === false ? [] : explode("\n", rtrim($c, "\n"));
}

/** The submissions received after line $from, once $done says the list is complete (or after a timeout). */
function received(int $from, callable $done): array
{
    for ($i = 0; $i < 100; $i++) {
        $submissions = array_map(static function ($l) {
            return json_decode($l, true);
        }, array_slice(lines(), $from));
        if ($done($submissions)) {
            return $submissions;
        }
        usleep(50000);
    }
    return $submissions;
}

/** How many requests ended: their SIGNAL_REQUEST_END. */
function ended(array $submissions): int
{
    return count(array_filter($submissions, static function ($s) {
        return ($s['signal']['signal'] ?? '') === 'SIGNAL_REQUEST_END';
    }));
}

function is_trace_id($id): bool
{
    return is_string($id) && $id !== '00000000000000000000000000000000' && preg_match('/^[0-9a-f]{32}$/D', $id) === 1;
}

/**
 * Checks the Ember trace IDs and signals of $requests requests' submissions. The extension and the SDK send each
 * request as SIGNAL_REQUEST_START, its events and spans, then SIGNAL_REQUEST_END after its `http` event ($http: one
 * per request) or, run from the command line, after its last event; every event and signal carries the START's ID.
 * Each ID must be fresh and independent of client headers. Returns why they are not, or null, and the
 * `connection` and `server` of each SIGNAL_DATABASE_CONNECTION in order.
 */
function check_requests(array $submissions, int $requests, bool $http): array
{
    $open = null;
    $httpSeen = false;
    $keys = [];
    $connections = [];
    foreach ($submissions as $i => $s) {
        $what = "submission $i " . json_encode($s);
        if (isset($s['traces'])) {
            if ($open === null) {
                return ["$what: spans outside a request", []];
            }
            continue;
        }
        if (isset($s['signal'])) {
            $key = $s['signal']['request'] ?? '';
            $signal = $s['signal']['signal'] ?? '';
            if ($signal === 'SIGNAL_REQUEST_START') {
                if ($open !== null) {
                    return ["$what: a request starts before $open ended", []];
                }
                if (!is_trace_id($key) || isset($keys[$key])) {
                    return ["$what: not a new Ember trace ID", []];
                }
                $keys[$key] = true;
                $open = $key;
                $httpSeen = false;
            } elseif ($open === null || $key !== $open) {
                return ["$what: outside its request (open: " . ($open ?? 'none') . ')', []];
            } elseif ($signal === 'SIGNAL_DATABASE_CONNECTION') {
                $connections[] = ['connection' => (int) ($s['signal']['connection'] ?? 0),
                    'server' => $s['signal']['server'] ?? ''];
            } elseif ($signal === 'SIGNAL_REQUEST_END') {
                if ($http && !$httpSeen) {
                    return ["$what: the request ends before its http event", []];
                }
                $open = null;
            } else {
                return ["$what: unknown signal", []];
            }
            continue;
        }
        $key = $s['event']['request'] ?? '';
        if ($key === ($s['event']['traceId'] ?? null) || $key === ($s['event']['id'] ?? null)) {
            return ["$what: reused external context as Ember trace ID", []];
        }
        if ($open === null || $key !== $open) {
            return ["$what: outside its request (open: " . ($open ?? 'none') . ')', []];
        } elseif ($s['event']['source'] === 'http') {
            if ($httpSeen) {
                return ["$what: a second http event", []];
            }
            $httpSeen = true;
        }
    }
    if ($open !== null) {
        return ["request $open never ended", []];
    }
    if (count($keys) !== $requests) {
        return [sprintf('%d requests, want %d', count($keys), $requests), []];
    }
    return [null, $connections];
}

function camel(string $k): string
{
    return lcfirst(str_replace('_', '', ucwords($k, '_')));
}

/** Protojson with camelCase names, defaults dropped and object keys sorted, so equal messages compare equal. */
function canon($v)
{
    if (!is_array($v)) {
        return $v;
    }
    if ($v === [] || array_keys($v) === range(0, count($v) - 1)) {
        return array_map('canon', $v);
    }
    $out = [];
    foreach ($v as $k => $x) {
        $k = camel($k);
        if (($k === 'ts' || $k === 'size') && is_int($x)) {
            $x = (string) $x;
        }
        $x = canon($x);
        if ($x === '' || $x === false || $x === null || $x === [] || $x === 'ENCODING_UNSPECIFIED'
            || $x === 'ORIGIN_CLIENT' || (($k === 'ts' || $k === 'size') && $x === '0')) {
            continue;
        }
        $out[$k] = $x;
    }
    ksort($out);
    return $out;
}

/**
 * Compares a received event with the expected one: `ts` must be set, `id` a UUIDv4 when none is expected; `request`
 * is not compared (check_requests checks it).
 */
function check_event(array $got, array $want): ?string
{
    $got = canon($got);
    $want = canon($want);
    if (empty($got['ts'])) {
        return 'event without ts';
    }
    unset($got['ts'], $want['ts'], $got['request'], $want['request']);
    if (!isset($want['id'])) {
        if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $got['id'] ?? '')) {
            return 'generated id is not a UUIDv4: ' . ($got['id'] ?? '');
        }
        unset($got['id']);
    }
    $g = json_encode($got, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    $w = json_encode($want, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    return $g === $w ? null : "got  $g\n      want $w";
}

// ---- vectors -----------------------------------------------------------------------------------------------------

function write_files(array $files): void
{
    foreach ($files as $path => $code) {
        $file = DOCROOT . $path;
        @mkdir(dirname($file), 0777, true);
        file_put_contents($file, $code);
    }
}

function run_vectors(string $mode, array $paths): void
{
    $vectors = [];
    foreach ($paths as $path) {
        $file = json_decode(file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
        foreach ($file['vectors'] as $v) {
            $v['php'] = basename($path) === 'php.json';
            $vectors[] = $v;
        }
    }
    listen();
    $config = null;
    foreach ($vectors as $v) {
        $name = ($v['php'] ? 'php.json' : 'php-http.json') . " [$mode]: " . $v['name'];
        $ini = $v['ini'] ?? [];
        if ($config !== $ini) {
            write_ini($mode, $ini);
            restart_apache();
            $config = $ini;
        }
        write_files($v['files'] ?? []);
        $database = !empty($v['database']) ? start_database() : null;
        $from = count(lines());
        $isHttp = static function ($e) {
            return $e['source'] === 'http';
        };
        // a command-line run is a request while ember.cli is on
        $n = isset($v['cli']) ? (int) (($ini['ember.cli'] ?? '0') === '1') : $v['repeat'] ?? 1;
        if (isset($v['cli'])) {
            exec('php ' . escapeshellarg(DOCROOT . $v['cli']) . ' 2>&1', $out);
            // the datagrams were sent before php exited
            usleep(300000);
            $submissions = received($from, static function () {
                return true;
            });
        } else {
            try {
                for ($i = 0; $i < $n; $i++) {
                    request($v['request']);
                }
            } catch (RuntimeException $e) {
                stop_database($database);
                fail($name, $e->getMessage());
                continue;
            }
            $submissions = received($from, static function ($submissions) use ($n) {
                return ended($submissions) >= $n;
            });
        }
        stop_database($database);
        $events = array_column($submissions, 'event');
        [$why, $connections] = check_requests($submissions, $n, !isset($v['cli']));
        if (!$why && $connections !== ($v['connections'] ?? [])) {
            $why = 'database connections signaled: ' . json_encode($connections) . ', want '
                . json_encode($v['connections'] ?? []);
        }
        if ($why) {
            fail($name, $why);
            continue;
        }
        if ($v['php']) {
            $want = $v['events'];
            $got = array_values(array_filter($events, static function ($e) {
                return $e['source'] === 'php';
            }));
        } else {
            $want = [$v['event']];
            $got = array_values(array_filter($events, $isHttp));
        }
        $why = null;
        if (count($got) !== count($want)) {
            $why = sprintf("%d events, want %d:\n      %s", count($got), count($want),
                implode("\n      ", array_map('json_encode', $got)));
        } else {
            foreach ($want as $i => $w) {
                if ($why = check_event($got[$i], $w)) {
                    $why = "event $i: $why";
                    break;
                }
            }
        }
        $why ? fail($name, $why) : pass($name);
    }
    stop_listening();
}

// ---- failure modes -----------------------------------------------------------------------------------------------

function get(string $target): array
{
    return request(['method' => 'GET', 'target' => $target, 'headers' => [['Host', 'localhost']]]);
}

function run_failures(): void
{
    write_files([
        '/stats.php' => '<?php @chmod("/tmp/ember-none", 0644); echo json_encode(ember_stats());',
        '/plain.php' => '<?php echo "plain";',
        '/routed.php' => '<?php ember_set_route("/" . str_repeat("r", 127)); eval("return 1;"); echo "ok";',
        '/trace.php' => '<?php echo ember_trace_id() === null ? "inactive" : "active";',
        '/sdk-stats.php' => '<?php echo json_encode(Ember\Client::stats());',
        '/loop.php' => '<?php for ($i = 0; $i < 2000; $i++) { @chmod("/tmp/ember-none", 0644); } echo json_encode(ember_stats());',
    ]);

    // extension: no socket, then a socket nobody reads from
    stop_listening();
    @unlink(SOCKET);
    write_ini('ext', []);
    restart_apache();
    [$s1, $b1] = get('/stats.php');
    [$s2, $b2] = get('/stats.php');
    $d1 = json_decode($b1, true)['dropped'] ?? -1;
    $d2 = json_decode($b2, true)['dropped'] ?? -1;
    // between the two counts: the first request's http event and end, the second's start and chmod
    $name = 'failures [ext]: missing socket: requests answer 200 and ember_stats() counts the drops';
    $s1 === 200 && $s2 === 200 && $d1 >= 1 && $d2 === $d1 + 4 && json_decode($b2, true)['sent'] === 0
        ? pass($name) : fail($name, "status $s1 $s2, bodies $b1 $b2");

    // Isolated fixture in the disposable worker. Identical bytes, a transformed value, a script-created
    // GET value and an evicted composition aren't evidence. A failed send must not affect any return.
    write_files([
        '/bounded/item' => 'fixture',
        '/bounded/read.php' => <<<'PHP'
<?php
if ($_GET !== ['name' => 'item', 'upper' => 'ITEM']) exit;
$before = ember_stats();
$first = __DIR__ . '/' . $_GET['name'];
$second = __DIR__ . '/' . $_GET['name'];
$changed = __DIR__ . '/' . strtolower($_GET['upper']);
$_GET['name'] = strtolower('ITEM');
$rewritten = __DIR__ . '/' . $_GET['name'];
foreach ([$first, __DIR__ . '/item', $changed, $rewritten] as $path) {
    if (file_get_contents($path) !== 'fixture') exit;
}
if (ember_stats()['read_untracked'] - $before['read_untracked'] !== 4) exit;
for ($i = 0; $i < 65; $i++) {
    if (file_get_contents($second) !== 'fixture') exit;
}
$after = ember_stats();
echo ($after['dropped'] - $before['dropped']) . ':' . ($after['read_untracked'] - $before['read_untracked']);
PHP,
    ]);
    write_ini('ext', ['ember.read_provenance' => '1', 'opcache.enable' => '1']);
    restart_apache();
    $name = 'failures [ext]: unknown read origins counted, observation cap reset on each request, reads unchanged';
    [$s1, $b1] = get('/bounded/read.php?name=item&upper=ITEM');
    [$s2, $b2] = get('/bounded/read.php?name=item&upper=ITEM');
    $s1 === 200 && $s2 === 200 && $b1 === '64:5' && $b2 === '64:5'
        ? pass($name) : fail($name, "status $s1 $s2, bodies $b1 $b2");

    write_ini('ext', []);
    listen();
    exec('kill -STOP ' . listener_pid());
    $start = microtime(true);
    exec('php -d ember.cli=1 ' . DOCROOT . '/loop.php 2>/dev/null', $out);
    $took = microtime(true) - $start;
    $stats = json_decode(implode('', $out), true);
    // the run's start signal and 2000 chmods
    $name = 'failures [ext]: full socket: calls never wait, the overflow is dropped and counted';
    $took < 5 && $stats && $stats['sent'] + $stats['dropped'] === 2001 && $stats['dropped'] > 0 && $stats['sent'] > 0
        ? pass($name) : fail($name, sprintf('took %.1fs, stats %s', $took, json_encode($stats)));

    // the SDK: the same sockets, never a visible failure; its start signal is dropped and counted
    write_ini('sdk', []);
    restart_apache();
    $start = microtime(true);
    [$s, $b] = get('/sdk-stats.php');
    $took = microtime(true) - $start;
    $want = json_encode(['sent' => 0, 'dropped' => 1, 'spans_dropped' => 0]);
    $name = 'failures [sdk]: full socket: the request answers at once, Ember\Client::stats() counts the drop';
    $s === 200 && $b === $want && $took < 2
        ? pass($name) : fail($name, sprintf('status %d body %s took %.1fs', $s, json_encode($b), $took));
    stop_listening();
    @unlink(SOCKET);
    [$s, $b] = get('/sdk-stats.php');
    $name = 'failures [sdk]: missing socket: the request answers, Ember\Client::stats() counts the drop';
    $s === 200 && $b === $want ? pass($name) : fail($name, "status $s body " . json_encode($b));

    // both loaded: the SDK leaves http and the signals to the extension
    listen();
    write_ini('ext', ['auto_prepend_file' => SDK]);
    restart_apache();
    $from = count(lines());
    [$s, $b] = get('/plain.php');
    usleep(300000);
    $n = count(lines()) - $from;
    $name = 'failures [ext]: with the SDK also prepended, one http event per request (and its two signals)';
    $s === 200 && $b === 'plain' && $n === 3 ? pass($name) : fail($name, "status $s, $n submissions, body $b");

    $events = array_column(one_request('/routed.php'), 'event');
    $name = 'combined [ext + sdk]: a 128-byte route replaces the script only on the http event';
    count($events) === 2 && $events[0]['operation'] === 'eval'
        && ($events[0]['parts'][1]['pairs'][0]['value'] ?? null) === 'GET /routed.php'
        && $events[1]['operation'] === 'GET /' . str_repeat('r', 127)
        ? pass($name) : fail($name, json_encode($events));

    // ember.enabled=0: nothing is captured
    listen();
    foreach (['ext' => ['/stats.php', ['sent' => 0, 'dropped' => 0]],
        'sdk' => ['/sdk-stats.php', ['sent' => 0, 'dropped' => 0, 'spans_dropped' => 0]]] as $mode => [$script, $stats]) {
        write_ini($mode, ['ember.enabled' => '0']);
        restart_apache();
        $from = count(lines());
        [$s, $b] = get($script);
        $name = "failures [$mode]: no Ember trace ID when disabled";
        get('/trace.php') === [200, 'inactive'] ? pass($name) : fail($name, 'unexpected trace ID or response');
        usleep(300000);
        $n = count(lines()) - $from;
        $name = "failures [$mode]: ember.enabled=0 submits nothing";
        $s === 200 && $n === 0 && json_decode($b, true) === $stats
            ? pass($name) : fail($name, "status $s, $n submissions, body $b");
    }
    stop_listening();
}

// ---- standalone --------------------------------------------------------------------------------------------------

/** The shared test receiver checks the sealed wire format and rejects any batch containing the marker in clear. */
function run_standalone(): void
{
    write_files([
        '/standalone.php' => <<<'PHP'
<?php
$client = Ember\Client::current();
@chmod('/tmp/ember-none', 0644);
$client->databaseConnection(91, 'db:5432');
$client->tracer('shop')->startSpan('checkout')->end();
$client->finish();
$stats = extension_loaded('ember') ? ember_stats() : Ember\Client::stats();
echo $stats['sent'] . ':' . $stats['dropped'];
PHP,
        '/fork.php' => <<<'PHP'
<?php
require_once '/opt/ember/sdk/autoload.php';
$client = new Ember\Client(Ember\Config::fromIni());
$client->start(); // a sender exists in the parent
$pid = pcntl_fork();
if ($pid < 0) exit(1);
$client->tracer()->startSpan($pid ? 'parent' : 'child')->end();
$client->finish();
if (Ember\Client::stats()['dropped']) exit(2);
if ($pid && (pcntl_waitpid($pid, $status) !== $pid || !pcntl_wifexited($status) || pcntl_wexitstatus($status))) exit(3);
PHP,
    ]);
    $key = '/tmp/standalone.key';
    $results = '/tmp/standalone.results';
    $marker = 'emberStandaloneSecret';
    $target = '/standalone.php?item=' . $marker;
    listen(); // a working agent socket must receive nothing, including on failure
    $receiver = proc_open(['ember-receiver', $key, $results, $marker], [], $pipes);
    try {
        for ($i = 0; $i < 300 && !is_file($key) && proc_get_status($receiver)['running']; $i++) {
            usleep(100000);
        }
        if (!is_file($key) || !chown($key, 'www-data') || !chmod($key, 0600)) {
            throw new RuntimeException('standalone test receiver did not provision a connection key');
        }
        foreach (['ext', 'sdk'] as $mode) {
            $node = "shop-$mode";
            $ini = ['ember.node' => $node, 'ember.key_file' => $key, 'auto_prepend_file' => SDK,
                'ffi.enable' => $mode === 'sdk' ? '1' : '0'];
            write_ini($mode, $ini);
            restart_apache();
            // The first worker request cannot depend on enrollment returning. The next request must reuse a
            // working sender even though PHP has already torn down the previous request's FFI objects.
            proc_terminate($receiver, 19); // SIGSTOP
            try {
                $start = microtime(true);
                $first = get($target);
                $took = microtime(true) - $start;
            } finally {
                proc_terminate($receiver, 18); // SIGCONT
            }
            $second = get($target);
            $name = "standalone [$mode]: requests complete while enrollment is unavailable";
            // SDK: start, binding, HTTP, span, end. Extension: start, chmod, span; HTTP and end after output.
            $ok = $mode === 'sdk' ? $first === [200, '5:0'] && $second === $first
                : $first === [200, '3:0'] && $second === [200, '8:0'];
            $ok && $took < 2 ? pass($name) : fail($name, "responses or latency wrong ($took s)");

            $wanted = ["registration $node service" => 1, "event $node http" => 2, "span $node" => 2];
            $wanted[$mode === 'ext' ? "event $node php" : "binding $node"] = 2;
            check_standalone($receiver, $results, "standalone [$mode]: sealed requests and spans", $wanted);

            // Parent and child both queue a span and exit normally. Inheriting the parent's runtime, freeing it
            // twice or waiting at request finish would lose a span or hang this command.
            sh('timeout 12 php -d ember.cli=1 ' . DOCROOT . '/fork.php');
            $wanted["registration $node service"] += 2;
            $wanted["span $node"] += 2;
            check_standalone($receiver, $results, "standalone [$mode]: fork and final flush", $wanted);

            $bad = ['missing library' => ['ember.native_library' => '/no/such/library.so'],
                'incomplete settings' => ['ember.key_file' => '']];
            if ($mode === 'sdk') {
                $bad['disabled FFI'] = ['ffi.enable' => '0'];
            }
            foreach ($bad as $why => $override) {
                write_ini($mode, $override + $ini);
                restart_apache();
                $name = "standalone [$mode]: $why drops without changing the response or falling back";
                get($target) === [200, $mode === 'sdk' ? '0:5' : '0:3'] && lines() === []
                    ? pass($name) : fail($name, 'incorrect drop count, unexpected output or agent traffic');
            }
        }
        if (PHP_VERSION_ID >= 80200) {
            require_once '/opt/ember/sdk/autoload.php';
            $dir = '/tmp/php-queue';
            mkdir($dir, 0700);
            Ember\Pure\Queue::prepare($dir, random_bytes(32));
            chown($dir, 'www-data');
            foreach (glob($dir . '/*') as $path) {
                chown($path, 'www-data');
            }
            $ini = ['auto_prepend_file' => SDK, 'ffi.enable' => '0', 'ember.php_queue' => $dir];
            write_ini('sdk', $ini);
            restart_apache();
            $name = 'pure PHP [sdk]: queues only HTTP and spans with no worker or FFI, stores no plaintext';
            $response = get($target);
            $filled = 0;
            foreach (glob($dir . '/[0-9]*') as $path) {
                $body = file_get_contents($path);
                if ($body !== '') {
                    $filled += str_contains($body, $marker) ? 100 : 1;
                }
            }
            $response === [200, '2:0'] && $filled === 2 && lines() === []
                ? pass($name) : fail($name, 'unexpected response, queue contents or agent traffic');
            unlink($dir . '/public');
            $name = 'pure PHP [sdk]: missing queue key drops without changing the response or falling back';
            get($target) === [200, '0:2'] && lines() === []
                ? pass($name) : fail($name, 'incorrect drop count, unexpected output or agent traffic');
        }
        if (!proc_get_status($receiver)['running']) {
            throw new RuntimeException('standalone test receiver rejected a submission');
        }
    } finally {
        proc_terminate($receiver);
        proc_close($receiver);
        @unlink($key);
        @unlink($results);
        stop_listening();
    }
}

function check_standalone($receiver, string $results, string $name, array $wanted): void
{
    for ($i = 0; $i < 100; $i++) {
        if (!proc_get_status($receiver)['running']) {
            throw new RuntimeException('standalone test receiver rejected a submission');
        }
        $counts = array_count_values(array_map('rtrim', @file($results) ?: []));
        if (!array_diff_assoc($wanted, $counts)) {
            pass($name);
            return;
        }
        usleep(50000);
    }
    fail($name, 'did not receive expected sealed records: ' . json_encode($counts));
}

// ---- actor -------------------------------------------------------------------------------------------------------

/** The value of the first pair named $key of the event's `header` part, or null. */
function header_value(array $event, string $key): ?string
{
    foreach ($event['parts'] ?? [] as $part) {
        if ($part['name'] === 'header') {
            foreach ($part['pairs'] ?? [] as $kv) {
                if ($kv['key'] === $key) {
                    return $kv['value'] ?? '';
                }
            }
        }
    }
    return null;
}

/**
 * ember.actor in both forms: each strategy reads the raw value (Authorization and Cookie before their length
 * masking, which the header part keeps), ember_set_actor() replaces it, ini_set() cannot change the setting, a value
 * is cut to 256 bytes at a UTF-8 boundary, and an invalid setting reads none. With the extension, `php` events of
 * the request carry the actor too.
 */
function run_actor(): void
{
    write_files([
        '/actor.php' => <<<'PHP'
<?php
$changed = @ini_set('ember.actor', 'header:X-Other');
if (isset($_GET['set'])) {
    ember_set_actor($_GET['set']);
}
eval('return 1;');
echo var_export($changed, true);
PHP,
    ]);
    $long = str_repeat('a', 255) . "\xc3\xa9"; // 257 bytes: the é is cut whole
    $cases = [
        ['none', '', [['Cookie', 'sid=s3cr3t'], ['X-Api-Key', 'k1']], '', ''],
        ['client address', 'client_address', [], '', '127.0.0.1'],
        ['header', 'header:X-Api-Key', [['X-Api-Key', 'k1']], '', 'k1'],
        ['missing header', 'header:X-Api-Key', [], '', ''],
        ['authorization header read raw', 'header:Authorization', [['Authorization', 'Bearer t0k']], '', 'Bearer t0k'],
        ['cookie read raw', 'cookie:sid', [['Cookie', 'theme=dark; sid="s3cr3t"']], '', 's3cr3t'],
        ['missing cookie', 'cookie:sid', [['Cookie', 'theme=dark']], '', ''],
        ['ember_set_actor wins', 'cookie:sid', [['Cookie', 'sid=s3cr3t']], 'claim-7', 'claim-7'],
        ['ember_set_actor without strategy', '', [], 'claim-7', 'claim-7'],
        ['capped', 'header:X-Api-Key', [['X-Api-Key', $long]], '', substr($long, 0, 255)],
        ['invalid setting', 'header:', [['X-Api-Key', 'k1']], '', ''],
    ];
    listen();
    foreach (['ext', 'sdk'] as $mode) {
        foreach ($cases as [$what, $setting, $headers, $set, $want]) {
            $name = "actor [$mode]: $what";
            write_ini($mode, ['ember.actor' => $setting]);
            restart_apache();
            $from = count(lines());
            $target = '/actor.php' . ($set !== '' ? '?set=' . rawurlencode($set) : '');
            try {
                [$status, $body] = request(['method' => 'GET', 'target' => $target,
                    'headers' => array_merge([['Host', 'localhost']], $headers)]);
            } catch (RuntimeException $e) {
                fail($name, $e->getMessage());
                continue;
            }
            $events = array_column(received($from, static function ($submissions) {
                return ended($submissions) >= 1;
            }), 'event');
            $http = array_values(array_filter($events, static function ($e) {
                return $e['source'] === 'http';
            }));
            $php = array_values(array_filter($events, static function ($e) {
                return $e['source'] === 'php';
            }));
            $actor = $http[0]['actor'] ?? '';
            $why = null;
            if ($status !== 200 || $body !== 'false') {
                $why = "status $status, ini_set returned $body";
            } elseif (count($http) !== 1 || $actor !== $want) {
                $why = sprintf('%d http events, actor %s, want %s', count($http), json_encode($actor),
                    json_encode($want));
            } elseif ($mode === 'ext' && (count($php) !== 1 || ($php[0]['actor'] ?? '') !== $want)) {
                $why = 'php events ' . json_encode($php) . ', want one with the actor';
            }
            foreach ($headers as [$header, $value]) {
                $key = strtolower($header);
                if (!$why && ($key === 'authorization' || $key === 'cookie')
                    && header_value($http[0], $key) !== (string) strlen($value)) {
                    $why = "$key header " . json_encode(header_value($http[0], $key)) . ', want its length';
                }
            }
            $why ? fail($name, $why) : pass($name);
        }
    }
    stop_listening();
}

// ---- SDK spans ---------------------------------------------------------------------------------------------------

/**
 * Decodes `Submission.traces` (base64 in `ember listen`'s JSON) with tests/otlp.py: the protobuf runtime and the
 * vendored OTLP protos, so an encoding mistake fails. Returns each ExportTraceServiceRequest as an array.
 */
function decode_traces(array $traces): array
{
    // through a file: a pipe each way could fill both
    file_put_contents('/tmp/ember-otlp.in', implode("\n", $traces) . "\n");
    $p = proc_open(['python3', __DIR__ . '/otlp.py'], [0 => ['file', '/tmp/ember-otlp.in', 'r'], 1 => ['pipe', 'w'],
        2 => ['file', '/tmp/ember-otlp.err', 'w']], $pipes);
    $out = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($p) !== 0) {
        throw new RuntimeException('otlp.py: ' . file_get_contents('/tmp/ember-otlp.err'));
    }
    return array_map(static function ($l) {
        return json_decode($l, true, 512, JSON_THROW_ON_ERROR);
    }, explode("\n", rtrim($out, "\n")));
}

/** The spans of decoded requests, each with `resource` and `scope` added. */
function spans_of(array $requests): array
{
    $spans = [];
    foreach ($requests as $r) {
        foreach ($r['resource_spans'] ?? [] as $rs) {
            foreach ($rs['scope_spans'] ?? [] as $ss) {
                foreach ($ss['spans'] ?? [] as $span) {
                    $span['resource'] = array_column($rs['resource']['attributes'] ?? [], 'value', 'key');
                    $span['scope'] = $ss['scope'] ?? [];
                    $spans[] = $span;
                }
            }
        }
    }
    return $spans;
}

/** Requests $target once and returns its submissions, through its SIGNAL_REQUEST_END. */
function one_request(string $target): array
{
    $from = count(lines());
    get($target);
    return received($from, static function ($submissions) {
        return ended($submissions) >= 1;
    });
}

/** Why the spans /traced.php exports are not what it made in the request $request, or null. */
function check_traced(array $spans, string $request): ?string
{
    if (count($spans) !== 2) {
        return count($spans) . ' spans, want 2: ' . json_encode($spans);
    }
    [$child, $root] = $spans;
    $attrs = array_column($root['attributes'] ?? [], 'value', 'key');
    $checks = [
        'the root is in the request\'s trace' => $root['trace_id'] === $request && $child['trace_id'] === $request,
        'resource' => ($root['resource']['service.name'] ?? null) === ['string_value' => 'unknown_service:php']
            && ($root['resource']['telemetry.sdk.name'] ?? null) === ['string_value' => 'ember'],
        'scope' => $root['scope'] === ['name' => 'vector', 'version' => '1.0'],
        'root' => $root['name'] === 'GET traced' && $root['kind'] === 'SPAN_KIND_SERVER'
            && !isset($root['parent_span_id']) && preg_match('/^[0-9a-f]{16}$/D', $root['span_id'])
            && $root['flags'] === 0x101 && !isset($root['status']),
        'root attributes' => $attrs === ['http.route' => ['string_value' => 'traced'], 'count' => ['int_value' => '2'],
            'zero' => ['int_value' => '0'], 'ratio' => ['double_value' => 0.5], 'ok' => ['bool_value' => true],
            'tags' => ['array_value' => ['values' => [['string_value' => 'a'], ['string_value' => 'b']]]]],
        'child' => $child['name'] === 'work' && $child['kind'] === 'SPAN_KIND_INTERNAL'
            && $child['parent_span_id'] === $root['span_id'] && $child['span_id'] !== $root['span_id']
            && $child['status'] === ['message' => 'failed', 'code' => 'STATUS_CODE_ERROR'],
        'child event' => count($child['events'] ?? []) === 1 && $child['events'][0]['name'] === 'step'
            && $child['events'][0]['attributes'] === [['key' => 'n', 'value' => ['int_value' => '-1']]],
        'times' => (int) $root['start_time_unix_nano'] <= (int) $child['start_time_unix_nano']
            && (int) $child['start_time_unix_nano'] <= (int) $child['events'][0]['time_unix_nano']
            && (int) $child['events'][0]['time_unix_nano'] <= (int) $child['end_time_unix_nano']
            && (int) $child['end_time_unix_nano'] <= (int) $root['end_time_unix_nano']
            && abs((int) $root['start_time_unix_nano'] / 1e9 - time()) < 60,
    ];
    foreach ($checks as $what => $ok) {
        if (!$ok) {
            return "$what: " . json_encode($spans);
        }
    }
    return null;
}

function run_traces(): void
{
    write_files([
        '/traced.php' => <<<'PHP'
<?php
$tracer = Ember\Client::current()->tracer('vector', '1.0');
$root = $tracer->startSpan('GET traced', Ember\Span::KIND_SERVER, ['http.route' => 'traced', 'count' => 2,
    'zero' => 0, 'ratio' => 0.5, 'ok' => true, 'tags' => ['a', 'b']]);
$child = $tracer->startSpan('work', Ember\Span::KIND_INTERNAL, [], $root);
$child->addEvent('step', ['n' => -1]);
$child->setStatus(Ember\Span::STATUS_ERROR, 'failed');
$child->end();
$root->end();
echo 'ok';
PHP,
        '/big.php' => <<<'PHP'
<?php
$client = Ember\Client::current();
$tracer = $client->tracer('big');
foreach ([90000, 200000, 90000, 90000] as $i => $n) {
    $tracer->startSpan("span $i", Ember\Span::KIND_INTERNAL, ['blob' => str_repeat('x', $n)])->end();
}
$client->flush();
echo json_encode(Ember\Client::stats());
PHP,
        '/export.php' => <<<'PHP'
<?php
$before = ember_stats();
$r = [ember_export_traces('abc'), ember_export_traces(str_repeat('x', 196608)), ember_export_traces('')];
$after = ember_stats();
$r[] = $after['sent'] - $before['sent'];
$r[] = $after['dropped'] - $before['dropped'];
echo json_encode($r);
PHP,
        '/db.php' => <<<'PHP'
<?php
$a = new Ember\Mysqli('127.0.0.1', 'wp', 'wp', '', 3306);
$b = new Ember\Mysqli();
$b->real_connect('127.0.0.1', 'wp', 'wp', '', 3306);
echo $a->thread_id, ' ', $b->thread_id;
PHP,
    ]);
    listen();

    foreach (['sdk', 'ext'] as $mode) {
        write_ini($mode, $mode === 'ext' ? ['auto_prepend_file' => SDK] : []);
        restart_apache();
        $name = "traces [$mode]: spans in Submission.traces decode as OTLP, in the request and its trace";
        $submissions = one_request('/traced.php');
        [$why] = check_requests($submissions, 1, true);
        $request = $submissions[0]['signal']['request'] ?? '';
        $traces = array_values(array_filter(array_column($submissions, 'traces')));
        $why = $why ?? (count($traces) === 1 ? check_traced(spans_of(decode_traces($traces)), $request)
            : count($traces) . ' trace submissions, want 1');
        // with the extension the spans go through ember_export_traces(): no watched call
        $php = array_filter(array_column($submissions, 'event'), static function ($e) {
            return $e['source'] === 'php';
        });
        $why = $why ?? ($php ? 'php events: ' . json_encode(array_values($php)) : null);
        $why ? fail($name, $why) : pass($name);
    }

    write_ini('ext', []);
    restart_apache();
    $name = 'traces [ext]: ember_export_traces() sends Submission.traces as given, refuses empty and oversized exports';
    $from = count(lines());
    [, $body] = get('/export.php');
    $body = json_decode($body, true);
    $submissions = received($from, static function ($submissions) {
        return ended($submissions) >= 1;
    });
    $traces = array_values(array_filter(array_column($submissions, 'traces')));
    $body === [true, false, false, 1, 1] && $traces === [base64_encode('abc')]
        ? pass($name) : fail($name, 'returned and counted ' . json_encode($body) . ', sent ' . json_encode($traces));

    write_ini('sdk', []);
    restart_apache();
    $name = 'traces [sdk]: a large export is split by span; a span over the limit alone is dropped and counted';
    $from = count(lines());
    [, $stats] = get('/big.php');
    $submissions = received($from, static function ($submissions) {
        return ended($submissions) >= 1;
    });
    $traces = array_values(array_filter(array_column($submissions, 'traces')));
    $spans = $traces ? spans_of(decode_traces($traces)) : [];
    $names = array_column($spans, 'name');
    count($traces) >= 2 && $names === ['span 0', 'span 2', 'span 3']
        && json_decode($stats, true) === ['sent' => 1 + count($traces), 'dropped' => 0, 'spans_dropped' => 1]
        ? pass($name) : fail($name, sprintf('%d submissions, spans %s, stats %s', count($traces), json_encode($names), $stats));

    $name = 'traces [sdk]: Ember\Mysqli signals the connections it opens';
    $database = start_database();
    $submissions = one_request('/db.php');
    stop_database($database);
    [$why, $connections] = check_requests($submissions, 1, true);
    $want = [['connection' => 1, 'server' => '127.0.0.1:3306'], ['connection' => 2, 'server' => '127.0.0.1:3306']];
    !$why && $connections === $want ? pass($name) : fail($name, $why ?? 'connections ' . json_encode($connections));
    stop_listening();
}

// ---- database servers --------------------------------------------------------------------------------------------

const MARIADB_DATA = '/tmp/ember-mariadb';
const MARIADB_SOCKET = '/run/mysqld/mysqld.sock';
const PG_DATA = '/tmp/ember-pg';
const PG_SOCKET_DIR = '/run/postgresql';

/** @var resource|null */
$mariadb = null;

/** PostgreSQL's server programs (the Debian package's directory). */
function pg_bin(string $program): string
{
    $dirs = glob('/usr/lib/postgresql/*/bin');
    if (!$dirs) {
        throw new RuntimeException('no PostgreSQL in /usr/lib/postgresql');
    }
    return end($dirs) . '/' . $program;
}

function as_postgres(string $cmd): string
{
    return sh('su postgres -s /bin/sh -c ' . escapeshellarg($cmd));
}

/**
 * Starts MariaDB (port 3306 on every address and MARIADB_SOCKET) and PostgreSQL (port 5432 on 127.0.0.1 and ::1 and
 * the socket directory PG_SOCKET_DIR), each with the user `shop` (password `pw`; PostgreSQL trusts every user).
 */
function start_servers(): void
{
    global $mariadb;
    sh('rm -rf ' . MARIADB_DATA . ' ' . PG_DATA . ' && mkdir -p /run/mysqld ' . PG_SOCKET_DIR
        . ' && chown mysql:mysql /run/mysqld && chown postgres:postgres ' . PG_SOCKET_DIR);
    sh('mariadb-install-db --user=mysql --datadir=' . MARIADB_DATA . ' --auth-root-authentication-method=socket'
        . ' --skip-test-db');
    $mariadb = proc_open(['mariadbd', '--no-defaults', '--user=mysql', '--datadir=' . MARIADB_DATA,
        '--socket=' . MARIADB_SOCKET, '--port=3306', '--bind-address=*', '--skip-name-resolve',
        '--pid-file=/tmp/ember-mariadb.pid'], [1 => ['file', '/tmp/ember-mariadb.log', 'w'],
        2 => ['file', '/tmp/ember-mariadb.log', 'a']], $pipes);
    for ($i = 0; $i < 300; $i++) {
        exec('mariadb-admin --socket=' . MARIADB_SOCKET . ' ping >/dev/null 2>&1', $out, $code);
        if ($code === 0) {
            break;
        }
        usleep(100000);
    }
    sh('mariadb --socket=' . MARIADB_SOCKET . ' -uroot -e ' . escapeshellarg("DELETE FROM mysql.global_priv WHERE "
        . "User = ''; FLUSH PRIVILEGES; CREATE USER shop@'%' IDENTIFIED BY 'pw'; "
        . "CREATE USER shop@localhost IDENTIFIED BY 'pw'"));
    as_postgres(pg_bin('initdb') . ' -D ' . PG_DATA . ' -A trust -U postgres');
    as_postgres(pg_bin('pg_ctl') . ' -D ' . PG_DATA . ' -w -l /tmp/ember-pg.log -o '
        . escapeshellarg('-k ' . PG_SOCKET_DIR . ' -h 127.0.0.1,::1 -p 5432') . ' start');
    sh(pg_bin('psql') . ' -h ' . PG_SOCKET_DIR . ' -U postgres -d postgres -c "CREATE ROLE shop LOGIN"');
}

function stop_servers(): void
{
    global $mariadb;
    if ($mariadb) {
        proc_terminate($mariadb, 9);
        proc_close($mariadb);
        $mariadb = null;
    }
    exec('su postgres -s /bin/sh -c ' . escapeshellarg(pg_bin('pg_ctl') . ' -D ' . PG_DATA . ' -m immediate stop')
        . ' >/dev/null 2>&1');
}

/**
 * Requests $target twice: each request's SIGNAL_DATABASE_CONNECTION signals must be the connections its body lists
 * (`connection` as the script read it, `server` as expected), and a persistent link (`persistent` in the body) must
 * be the same server connection in both requests.
 */
function check_connections(string $name, string $target): void
{
    $from = count(lines());
    $bodies = [get($target)[1], get($target)[1]];
    $submissions = received($from, static function ($submissions) {
        return ended($submissions) >= 2;
    });
    [$why] = check_requests($submissions, 2, true);
    $persistent = [];
    $request = -1;
    $got = [[], []];
    foreach ($submissions as $s) {
        $signal = $s['signal']['signal'] ?? '';
        $request += $signal === 'SIGNAL_REQUEST_START' ? 1 : 0;
        if ($signal === 'SIGNAL_DATABASE_CONNECTION') {
            $got[$request][] = ['connection' => (int) $s['signal']['connection'],
                'server' => $s['signal']['server'] ?? ''];
        }
    }
    foreach ($bodies as $i => $body) {
        $body = json_decode($body, true);
        if (!$why && !is_array($body)) {
            $why = "request $i answered " . json_encode($bodies[$i]);
        }
        if (!$why && $got[$i] !== $body['connections']) {
            $why = "request $i signaled " . json_encode($got[$i]) . ', want ' . json_encode($body['connections']);
        }
        if (!$why && in_array(0, array_column($body['connections'], 'connection'), true)) {
            $why = "request $i: a connection failed: " . json_encode($body);
        }
        $persistent[] = $body['persistent'] ?? null;
    }
    if (!$why && $persistent[0] !== $persistent[1]) {
        $why = 'persistent links differ between requests: ' . json_encode($persistent);
    }
    $why ? fail($name, $why) : pass($name);
}

function run_databases(): void
{
    write_files([
        '/servers.php' => <<<'PHP'
<?php
mysqli_report(MYSQLI_REPORT_OFF);
$want = [];
$a = new mysqli('127.0.0.1', 'shop', 'pw');
$want[] = [$a->thread_id, '127.0.0.1:3306'];
$b = mysqli_connect('localhost', 'shop', 'pw', '', 0, '/run/mysqld/mysqld.sock');
$want[] = [$b->thread_id, 'unix:/run/mysqld/mysqld.sock'];
$c = mysqli_init();
mysqli_real_connect($c, '[::1]', 'shop', 'pw', '', 3306);
$want[] = [$c->thread_id, '[::1]:3306'];
$d = new mysqli('p:IP6-LOCALHOST', 'shop', 'pw');
$want[] = [$d->thread_id, 'ip6-localhost:3306'];
@mysqli_connect('127.0.0.1', 'shop', 'pw', '', 1);
$p = pg_connect('host=127.0.0.1 user=shop dbname=postgres');
$want[] = [pg_get_pid($p), '127.0.0.1:5432'];
$q = pg_connect('host=/run/postgresql user=shop dbname=postgres');
$want[] = [pg_get_pid($q), 'unix:/run/postgresql/.s.PGSQL.5432'];
$r = pg_pconnect('host=::1 port=5432 user=shop dbname=postgres');
$want[] = [pg_get_pid($r), '[::1]:5432'];
$s = pg_connect('host=IP6-LOCALHOST user=shop dbname=postgres');
$want[] = [pg_get_pid($s), 'ip6-localhost:5432'];
$t = pg_connect('host=127.0.0.1 user=shop dbname=postgres');
$want[] = [pg_get_pid($t), '127.0.0.1:5432'];
@pg_connect('host=127.0.0.1 port=1 user=shop dbname=postgres');
echo json_encode(['connections' => array_map(static function ($w) {
    return ['connection' => (int) $w[0], 'server' => $w[1]];
}, $want), 'persistent' => [$d->thread_id, pg_get_pid($r)]]);
PHP,
        '/sdk-servers.php' => <<<'PHP'
<?php
$want = [];
$a = new Ember\Mysqli('127.0.0.1', 'shop', 'pw');
$want[] = [$a->thread_id, '127.0.0.1:3306'];
$b = new Ember\Mysqli('localhost', 'shop', 'pw', '', 0, '/run/mysqld/mysqld.sock');
$want[] = [$b->thread_id, 'unix:/run/mysqld/mysqld.sock'];
$c = new Ember\Mysqli();
$c->real_connect('[::1]', 'shop', 'pw', '', 3306);
$want[] = [$c->thread_id, '[::1]:3306'];
$p = pg_connect('host=/run/postgresql user=shop dbname=postgres');
Ember\Client::current()->databaseConnection(pg_get_pid($p), 'unix:/run/postgresql/.s.PGSQL.5432');
$want[] = [pg_get_pid($p), 'unix:/run/postgresql/.s.PGSQL.5432'];
$q = pg_connect('host=127.0.0.1 user=shop dbname=postgres');
Ember\Client::current()->databaseConnection(pg_get_pid($q), 'IP6-LocalHost.:5432');
$want[] = [pg_get_pid($q), 'ip6-localhost:5432'];
Ember\Client::current()->databaseConnection(pg_get_pid($q), '[::ffff:127.0.0.1]:5432');
$want[] = [pg_get_pid($q), '127.0.0.1:5432'];
Ember\Client::current()->databaseConnection(pg_get_pid($q), '::1:5432');
Ember\Client::current()->databaseConnection(pg_get_pid($q), 'db.internal');
Ember\Client::current()->databaseConnection(pg_get_pid($q), 'unix:relative.sock');
echo json_encode(['connections' => array_map(static function ($w) {
    return ['connection' => (int) $w[0], 'server' => $w[1]];
}, $want)]);
PHP,
        '/nopgsql.php' => <<<'PHP'
<?php
echo extension_loaded('pgsql') || extension_loaded('mysqli') ? 'loaded' : 'absent';
@chmod('/tmp/ember-nopgsql', 0600);
PHP,
    ]);
    start_servers();
    listen();
    try {
        write_ini('ext', []);
        restart_apache();
        check_connections('databases [ext]: mysqli and pgsql connects signal the server id and the server reached, '
            . 'a reused link again, a failed connect not', '/servers.php');

        write_ini('sdk', []);
        restart_apache();
        check_connections('databases [sdk]: Ember\Mysqli and databaseConnection() signal the canonical server, '
            . 'anything else not', '/sdk-servers.php');

        $name = 'databases [ext]: without mysqli and pgsql loaded the extension runs';
        $from = count(lines());
        exec('php -n -d extension=ember -d ember.cli=1 ' . DOCROOT . '/nopgsql.php 2>&1', $out);
        usleep(300000);
        $submissions = received($from, static function () {
            return true;
        });
        [$why] = check_requests($submissions, 1, false);
        $events = array_column($submissions, 'event');
        $why = $why ?? (implode('', $out) !== 'absent' ? 'output ' . json_encode($out)
            : (count($events) !== 1 ? 'events ' . json_encode($events) : null));
        $why ? fail($name, $why) : pass($name);
    } finally {
        stop_listening();
        stop_servers();
    }
}

$mode = $argv[1] ?? '';
try {
    if ($mode === 'ext' || $mode === 'sdk') {
        run_vectors($mode, array_slice($argv, 2));
    } elseif ($mode === 'traces') {
        run_traces();
    } elseif ($mode === 'failures') {
        run_failures();
    } elseif ($mode === 'standalone') {
        run_standalone();
    } elseif ($mode === 'actor') {
        run_actor();
    } elseif ($mode === 'databases') {
        run_databases();
    } else {
        fwrite(STDERR, "usage: runner.php ext|sdk VECTORS... | traces | failures | standalone | actor | databases\n");
        exit(2);
    }
} finally {
    stop_listening();
    exec('apache2ctl -k stop 2>/dev/null');
}
exit($failures ? 1 : 0);
