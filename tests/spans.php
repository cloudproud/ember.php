<?php
// The server span of a request, job roots, mysqli spans, the span limit and captures of requests that die.
declare(strict_types=1);

use Ember\Client;
use Ember\Config;
use Ember\Span;

require __DIR__ . '/support.php';

$agent = new Agent();

// One trace per request, named as its http event, however the request ends.
$server = new Server($agent);
$start = '$t = Ember\Client::current()->tracer("test"); $t->startSpan("step")->end(); ';
$operation = static function (array $capture): array {
    check(count($capture['events']) === 1, 'Expected one http event');
    return pairs(fields($capture['events'][0])[19]);
};
foreach ([
    'script' => ['', '/index.php', 0],
    'route' => ['ember_set_route("/orders/{id}");', '/orders/{id}', 0],
    'server error' => ['ember_set_route("/orders/{id}"); http_response_code(503);', '/orders/{id}', 2],
    'exit' => ['ember_set_route("/orders/{id}"); exit;', '/orders/{id}', 0],
    'exception' => ['ember_set_route("/orders/{id}"); throw new Exception("x");', '/orders/{id}', 2],
    'out of memory' => ['ember_set_route("/orders/{id}"); str_repeat("x", 1 << 30);', '/orders/{id}', 2],
    'miss' => ['ember_set_route(""); http_response_code(404);', null, 0],
    'own server span' => ['ember_set_route("/orders/{id}"); $s = $t->startSpan("mine", Ember\Span::KIND_SERVER); $s->end();',
        '/orders/{id}', 0],
] as $name => [$code, $route, $status]) {
    if ($name === 'out of memory' && PHP_VERSION_ID < 80000) {
        continue; // some builds of PHP 7.4's web server exit when a script runs out of memory, without the SDK too
    }
    $server->run($start . $code);
    $capture = $agent->capture();
    $root = root($capture['spans']);
    check($root['kind'] === Span::KIND_SERVER && $root['trace'] === $capture['request'] && $root['status'] === $status
        && $root['attributes']['http.request.method'] === 'GET', "$name: server span");
    check(($root['attributes']['http.route'] ?? null) === $route, "$name: route " . json_encode($root['attributes']));
    check($operation($capture) === [['method', 'GET'], ['route', $route ?? '/index.php']], "$name: event and trace disagree");
    foreach ($capture['spans'] as $span) {
        check($span === $root || $span['parent'] === $root['id'], "$name: {$span['name']} is no child of the request");
    }
}
$server->run('echo "no spans";');
check($agent->capture()['spans'] === [], 'A request without spans needs no trace');
$server->run('$t = Ember\Client::current()->tracer(); $s = $t->startSpan("mine", Ember\Span::KIND_SERVER,'
    . '["http.request.method" => "GET"]); ember_set_route("/late/{id}"); $t->startSpan("step")->end(); $s->end();');
$root = root($agent->capture()['spans']);
check($root['name'] === 'mine' && $root['attributes']['http.route'] === '/late/{id}', 'The service\'s own server span');
unset($server);

// Jobs head their own trace, one after the other, also under one client. A route does not apply to them.
$client = new Client(new Config($agent->path));
$client->startScope();
$tracer = $client->tracer('worker');
foreach (['invoice.send', 'invoice.remind'] as $name) {
    $job = $tracer->startSpan($name, Span::KIND_CONSUMER, ['ember.job' => $name]);
    ember_set_route('/orders/{id}');
    $tracer->startSpan('step')->end();
    $job->setStatus(Span::STATUS_ERROR)->end();
}
$client->finish();
$capture = $agent->capture();
check($capture['events'] === [] && count($capture['spans']) === 4, 'Jobs are no HTTP requests');
foreach (array_chunk($capture['spans'], 2) as $i => [$step, $job]) {
    check($job['parent'] === '' && $step['parent'] === $job['id'] && $job['status'] === 2
        && $job['attributes'] === ['ember.job' => ['invoice.send', 'invoice.remind'][$i]], 'Job root');
}

foreach ([
    ['postgresql', '/* private */ SELECT id FROM orders WHERE note = $$private$$ AND customer = $1',
        'SELECT id FROM orders WHERE note = ? AND customer = $1'],
    ['mysql', "SELECT 3, 'private', 0xabcdef # private", 'SELECT ?, ?, ?'],
    ['mysql', "SELECT 'private", null],
    ['mysql', 'SELECT ' . str_repeat('x', 8192), null],
    ['mysql', 'private_command', null],
] as [$system, $sql, $expected]) {
    $attributes = Ember\Sql::attributes($sql, $system);
    check(($attributes['db.query.template'] ?? null) === $expected, 'SQL template');
    check(strpos(json_encode($attributes), 'private') === false, 'Literal or untrusted selector in SQL attributes');
}

$client = new Client(new Config($agent->path));
$client->startScope();
$client->tracer()->startSpan('db.query', Span::KIND_CLIENT, [
    'db.system' => 'postgresql', 'db.statement' => "SELECT id FROM orders WHERE name = 'private'",
    'db.query.parameter.1' => 'private', 'db.response.returned_rows' => 3,
])->end();
$client->finish();
$attributes = $agent->capture()['spans'][0]['attributes'];
check($attributes === ['db.system' => 'postgresql', 'db.statement' => 'SELECT id FROM orders WHERE name = ?',
    'db.response.returned_rows' => 3, 'db.operation.name' => 'SELECT'], 'Client SQL and bind parameters');

if (!extension_loaded('mysqli')) {
    echo "Skipped mysqli spans: the extension is not loaded\n";
} else {
    $probe = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr(strrchr(stream_socket_get_name($probe, false), ':'), 1);
    fclose($probe);
    $database = proc_open([PHP_BINARY, __DIR__ . '/mysql.php', (string) $port], [1 => ['pipe', 'w']], $pipes);
    try {
        check(fgets($pipes[1]) === "listening\n", 'Database did not start');
        mysqli_report(MYSQLI_REPORT_OFF);
        $client = new Client(new Config($agent->path));
        $client->startScope();
        $job = $client->tracer()->startSpan('report', Span::KIND_INTERNAL, ['ember.job' => 'report']);
        $db = new Ember\Mysqli('127.0.0.1', 'shop', 'secret', 'shop', $port);
        $db->query("INSERT INTO orders VALUES ('private')");
        $statement = $db->prepare('SELECT 1');
        check($statement instanceof mysqli_stmt && $statement->execute(), 'Prepared statement');
        check($db->query('(select fail)') === false && $db->errno === 1064, 'Failed query');
        check($db->prepare('DELETE fail') === false && $db->errno === 1064, 'Failed prepare');
        mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
        try {
            $db->query('UPDATE fail');
            check(false, 'Expected an exception');
        } catch (mysqli_sql_exception $e) {
        }
        for ($i = 0; $i < 600; ++$i) {
            $db->query('SET @a = 1');
        }
        $job->end();
        $db->query('SELECT 2');
        $client->finish();
        $capture = $agent->capture();
        $client = new Client(new Config($agent->path));
        $client->startScope();
        $db->query('SELECT 3');
        $db->query('SELECT 4');
        $client->finish();
        $next = $agent->capture();
        $statement->close();
        $db->close();
    } finally {
        proc_terminate($database);
        proc_close($database);
    }
    foreach ([$capture, $next] as $unit) {
        check($unit['connections'] === ["127.0.0.1:$port"] && $unit['ids'] === [1] && $unit['released'] === [1], 'Connection signal');
    }
    check(count($capture['spans']) === 512, count($capture['spans']) . ' spans, expected the limit of 512');
    $root = root($capture['spans']);
    check($root['attributes'] === ['ember.job' => 'report'] && strpos(json_encode($capture), 'private') === false, 'Job');
    $server = ['db.system.name' => 'mysql', 'db.namespace' => 'shop', 'server.address' => '127.0.0.1', 'server.port' => $port];
    $server['db.connection.id'] = '1';
    foreach ([['INSERT', 0, 'INSERT INTO orders VALUES(?)'], ['SELECT', 0, 'SELECT ?'], ['SELECT', 2, '(SELECT fail)'],
        ['DELETE', 2, 'DELETE fail'], ['UPDATE', 2, 'UPDATE fail']] as $i => [$verb, $status, $template]) {
        $span = $capture['spans'][$i];
        check($span['kind'] === Span::KIND_CLIENT && $span['parent'] === $root['id'] && $span['status'] === $status
            && $span['attributes'] === $server + ['db.operation.name' => $verb, 'db.query.template' => $template]
                + ($verb === 'INSERT' ? ['db.response.affected_rows' => 0] : []), "$verb: " . json_encode($span));
    }
}
echo 'Verified SDK spans on PHP ', PHP_VERSION, "\n";
