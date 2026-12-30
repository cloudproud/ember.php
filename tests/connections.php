<?php
// The signals of PDO connections, against the servers EMBER_TEST_PGSQL and EMBER_TEST_MYSQL name (README.md, "Test").
declare(strict_types=1);

use Ember\Client;
use Ember\Config;

require __DIR__ . '/support.php';

const BUFFERED = 1000; // PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, whose name PHP 8.5 deprecates

/** The service's own statement class, which must see only the service's statements. */
final class Statement extends PDOStatement
{
    /** @var int */
    public static $made = 0;

    private function __construct()
    {
        self::$made++;
    }
}

set_error_handler(static function (int $level, string $message): bool {
    throw new ErrorException($message);
});
$agent = new Agent();
/** One unit of work, and the connections it signaled as `[id, server]`. */
$unit = static function (callable $work, ?Config $config = null) use ($agent): array {
    $client = new Client($config ?? new Config($agent->path));
    $client->startScope();
    $work($client);
    $client->finish();
    if ($config !== null) {
        return [];
    }
    $capture = $agent->capture();
    // The process goes on: what it holds open is nobody's.
    check($capture['released'] === $capture['ids'], 'Connections after the unit');
    return array_map(null, $capture['ids'], $capture['connections']);
};

foreach (['EMBER_TEST_PGSQL' => ['pgsql', 'SELECT pg_backend_pid()'], 'EMBER_TEST_MYSQL' => ['mysql', 'SELECT CONNECTION_ID()']]
    as $variable => [$driver, $ask]) {
    if (!getenv($variable) || !extension_loaded("pdo_$driver")) {
        echo "Skipped $driver connections: set $variable and load pdo_$driver\n";
        continue;
    }
    $url = parse_url(getenv($variable));
    $server = "{$url['host']}:{$url['port']}";
    $connect = static function (array $options = [], bool $subclass = false) use ($driver, $url): PDO {
        // Pdo\Pgsql and Pdo\Mysql
        $open = $subclass && PHP_VERSION_ID >= 80400 ? [PDO::class, 'connect'] : static function (...$arguments): PDO {
            return new PDO(...$arguments);
        };
        return $open("$driver:host={$url['host']};port={$url['port']};dbname=" . substr($url['path'], 1), $url['user'],
            $url['pass'], $options + [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    };
    $id = static function (PDO $pdo) use ($ask): int {
        return (int) $pdo->query($ask)->fetchColumn();
    };

    foreach ([PDO::ERRMODE_SILENT, PDO::ERRMODE_WARNING, PDO::ERRMODE_EXCEPTION] as $mode) {
        foreach ([true, false] as $emulate) {
            $pdo = $connect([PDO::ATTR_ERRMODE => $mode, PDO::ATTR_EMULATE_PREPARES => $emulate, PDO::ATTR_STATEMENT_CLASS => [Statement::class]]
                + ($driver === 'mysql' ? [BUFFERED => $emulate] : []));
            Statement::$made = 0;
            $signals = $unit(static function (Client $client) use ($pdo, $server): void {
                $client->pdoConnection($pdo, $server);
            });
            check(Statement::$made === 0, 'The service\'s statement class saw a statement of ours');
            check($signals === [[$id($pdo), $server]], "$driver: signaled " . json_encode($signals));
            check((int) $pdo->getAttribute(PDO::ATTR_ERRMODE) === $mode
                && (bool) $pdo->getAttribute(PDO::ATTR_EMULATE_PREPARES) === $emulate, 'Attributes of the connection changed');
        }
    }

    // A connection that serves many units, and one PHP keeps for the next request. Each unit signals it.
    $pdo = $connect();
    $expected = [[$id($pdo), $server]];
    for ($i = 0; $i < 2; $i++) {
        check($unit(static function (Client $client) use ($pdo, $server): void {
            $client->pdoConnection($pdo, $server);
        }) === $expected, "$driver: unit $i of one connection");
        $kept = $connect([PDO::ATTR_PERSISTENT => true]);
        $signals = $unit(static function (Client $client) use ($kept, $server): void {
            $client->pdoConnection($kept, $server);
        });
        check($signals === [[$first = $first ?? $id($kept), $server]] && $id($kept) === $first, "$driver: persistent connection");
        unset($kept);
    }
    unset($first);

    // Without scopes the process ends with the request, and so do its connections, except those PHP keeps for the next.
    // Before any request a connection belongs to none.
    foreach ([false, true] as $persistent) {
        $code = 'require $argv[1]; $c = new Ember\Client(new Ember\Config($argv[2]));'
            . '$pdo = new PDO($argv[3], $argv[4], $argv[5], [PDO::ATTR_PERSISTENT => (bool) $argv[6]]); $c->pdoConnection($pdo, $argv[7]);'
            . '$c->start(); $c->pdoConnection($pdo, $argv[7]); $c->finish(); echo $pdo->query($argv[8])->fetchColumn();';
        $command = [PHP_BINARY, '-r', $code, dirname(__DIR__) . '/autoload.php', $agent->path,
            "$driver:host={$url['host']};port={$url['port']};dbname=" . substr($url['path'], 1), $url['user'], $url['pass'],
            (string) (int) $persistent, $server, $ask];
        $process = proc_open($command, [1 => ['pipe', 'w']], $pipes);
        $number = (int) stream_get_contents($pipes[1]);
        check(proc_close($process) === 0, 'Request failed');
        $capture = $agent->capture();
        check($capture['ids'] === [$number] && $capture['released'] === ($persistent ? [$number, $number] : [$number]),
            "$driver: connections that stay open: " . json_encode($capture));
    }

    // A closed connection's object id is used again: never signal the old number.
    foreach ([1, 2, 3] as $i) {
        $pdo = null;
        $pdo = $connect([], $i === 2);
        check($unit(static function (Client $client) use ($pdo, $server): void {
            $client->pdoConnection($pdo, $server);
        }) === [[$id($pdo), $server]], "$driver: new connection $i");
    }

    if ($driver === 'pgsql') {
        // A transaction that failed refuses every statement until it is rolled back.
        $pdo = $connect();
        $expected = $id($pdo);
        $pdo->beginTransaction();
        try {
            $pdo->query('SELECT 1/0');
        } catch (PDOException $e) {
        }
        check($unit(static function (Client $client) use ($pdo, $server): void {
            $client->pdoConnection($pdo, $server);
        }) === [[$expected, $server]] && $pdo->inTransaction() && $pdo->rollBack() && $id($pdo) === $expected, 'Failed transaction');
        continue;
    }

    $questions = static function (PDO $pdo): int {
        return (int) $pdo->query("SHOW SESSION STATUS LIKE 'Questions'")->fetchColumn(1);
    };
    $pdo = $connect();
    $before = $questions($pdo);
    $signal = static function (Client $client) use ($pdo, $server): void {
        $client->pdoConnection($pdo, $server);
    };
    $unit($signal, new Config($agent->path, 65536, '', false));
    $unit(static function (Client $client) use ($pdo): void {
        $client->pdoConnection($pdo, 'no address');
    });
    check($questions($pdo) === $before + 1, 'Asked for an id that is not sent');
    $unit($signal);
    $unit($signal);
    check($questions($pdo) === $before + 3, 'Expected one statement per connection');

    // A result still being read, a transaction and what the last statement left stay the service's.
    $pdo = $connect([BUFFERED => false]);
    $rows = $pdo->query('SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3');
    $rows->fetchColumn();
    check($unit($signal = static function (Client $client) use ($pdo, $server): void {
        $client->pdoConnection($pdo, $server);
    }) === [] && $rows->fetchAll(PDO::FETCH_COLUMN) == [2, 3], 'Open result');
    $expected = [[$id($pdo), $server]];
    check($unit($signal) === $expected, 'A failed question must not be the last');
    $pdo->exec('CREATE TEMPORARY TABLE notes (id INT PRIMARY KEY AUTO_INCREMENT, note VARCHAR(9))');
    $pdo->beginTransaction();
    $pdo->exec("INSERT INTO notes (note) VALUES ('a'), ('b')");
    $rows = $pdo->query('SELECT id FROM notes');
    check($unit($signal) === $expected && count($rows->fetchAll()) === 2, 'A known connection with an open result');
    $pdo->exec("INSERT INTO notes (note) VALUES ('c'), ('d')");
    check($unit($signal) === $expected && $pdo->lastInsertId() === '3'
        && $pdo->query('SELECT ROW_COUNT()')->fetchAll(PDO::FETCH_COLUMN) == [2], 'What the last statement left');
    $pdo->rollBack();
    check($pdo->query('SELECT COUNT(*) FROM notes')->fetchAll(PDO::FETCH_COLUMN) == [0], 'Transaction');
}

if (extension_loaded('pdo_sqlite')) {
    $pdo = new PDO('sqlite::memory:');
    check($unit(static function (Client $client) use ($pdo): void {
        $client->pdoConnection($pdo, 'db.internal:5432');
    }) === [], 'SQLite has no server');
}
echo 'Verified PDO connections on PHP ', PHP_VERSION, "\n";
