<?php
// What the SDK collects of the database's answers, on SQLite and the servers EMBER_TEST_PGSQL and EMBER_TEST_MYSQL name.
declare(strict_types=1);

use Ember\Access;
use Ember\Client;
use Ember\Config;
use Ember\Mysqli;

require __DIR__ . '/support.php';

set_error_handler(static function (int $level, string $message): bool {
    if (error_reporting() & $level) {
        throw new ErrorException($message);
    }
    return true;
});

/** The service's own statement class. */
class OwnStatement extends PDOStatement
{
    private function __construct()
    {
    }
}

class Letter
{
    /** @var mixed */
    public $id;
    /** @var mixed */
    public $doctor_id;
    /** @var mixed */
    public $state;
    /** @var mixed */
    public $body;
    /** @var array */
    private $made;

    public function __construct(...$arguments)
    {
        $this->made = $arguments;
    }
}

class Extra
{
    /** @var mixed */
    public $id;
    /** @var mixed */
    public $extra;
}

/** @return mixed the value of an encoded Cell; its text, true, false or null */
function cell(string $bytes)
{
    $cell = fields($bytes);
    return isset($cell[1]) ? $cell[1][0] === 1 : $cell[3][0] ?? null;
}

/** An encoded Access as `who`, `statements`, `claims` and `partial`, or null for ''. */
function access(string $bytes): ?array
{
    if ($bytes === '') {
        return null;
    }
    $rows = static function (string $rows): array {
        $rows = fields($rows);
        return array_map(static function (array $row) use ($rows): array {
            // Two columns of one name: each with its value.
            return count(array_unique($rows[1])) === count($rows[1]) ? array_combine($rows[1], $row) : array_map(null, $rows[1], $row);
        }, array_chunk(array_map('cell', $rows[2]), count($rows[1])));
    };
    $access = fields($bytes);
    return ['who' => $rows($access[1][0])[0], 'statements' => array_map(static function (string $s) use ($rows): array {
        $s = fields($s);
        $bound = array_map('cell', $s[3] ?? []);
        return ['text' => $s[1][0], 'mysql' => isset($s[2]), 'bound' => isset($s[4]) ? array_combine($s[4], $bound) : $bound,
            'count' => $s[5][0] ?? 0, 'rows' => isset($s[6]) ? $rows($s[6][0]) : []];
    }, $access[2] ?? []), 'claims' => array_map(static function (string $claim): array {
        $claim = fields($claim);
        return [$claim[1][0], isset($claim[2]), $claim[3][0] ?? ''];
    }, $access[3] ?? []), 'partial' => isset($access[4])];
}

$agent = new Agent();
$get = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'SCRIPT_NAME' => '/index.php'];
/** One request of a worker, and the access its event has. */
$request = static function (callable $work, ?Config $config = null, ?array $person = ['id' => 7]) use ($agent, $get): ?array {
    $client = new Client($config ?? new Config($agent->path));
    $client->startScope();
    $client->setPerson($person);
    try {
        $work($client);
    } finally {
        $client->finishHttp($get, '', 200, 0);
        $event = fields($agent->capture()['events'][0]);
    }
    return access($event[23][0] ?? '');
};

// What is kept of a value, and what is not.
$long = str_repeat('é', 40);
$stream = fopen('php://memory', 'r+b');
fwrite($stream, 'scan');
rewind($stream);
$access = new Access(['sessions', ' cache ', '']);
$access->person(['id' => 7, 'role' => 'doctor', 'password' => 'hunter2', 'tags' => ['a'], 'email' => 'a@b.nl', 'boss' => null,
    'admin' => false]);
$at = $access->statement('select * from letters where id = ? and x = ?', false, [1 => 'draft', 0 => 12], 0);
$access->row($at, ['id' => 12, 'state' => 'signed', 'big' => $long, 'bad' => "\xff", 'open' => false, 'scan' => $stream, 'none' => null,
    'remember_token' => 'abc', 'api_key' => '', 'price' => 1.5, 'empty' => '', 0 => 'x']);
$access->statement('update users set password = :password, seen = :seen where id = :id', true,
    [':password' => 'hunter2', 'seen' => 'x y', ':id' => '7'], 1);
$got = access($access->encode());
check($got === ['who' => ['id' => '7', 'role' => 'doctor', 'boss' => null, 'admin' => false], 'statements' => [
    ['text' => 'select * from letters where id = ? and x = ?', 'mysql' => false, 'bound' => ['12', 'draft'], 'count' => 0, 'rows' => [
        ['id' => '12', 'state' => 'signed', 'big' => '…', 'bad' => '…', 'open' => false, 'scan' => '…', 'none' => null,
            'remember_token' => '…', 'api_key' => '', 'price' => '…', 'empty' => '']]],
    ['text' => 'update users set password = :password, seen = :seen where id = :id', 'mysql' => true,
        'bound' => ['id' => '7', 'password' => '…', 'seen' => '…'], 'count' => 1, 'rows' => []]],
    'claims' => [], 'partial' => false], 'Values: ' . json_encode($got));
check(stream_get_contents($stream) === 'scan', 'A stream was read');
check($access->encode() === '' && $access->statement('select 1', false, [], 1) === null, 'Collected after the end');

// Of a person nothing is sent while nothing is known but what is empty, a text or a secret.
$access = new Access([]);
$access->person(['id' => null, 'role' => '', 'name' => 'Anna de Wit', 'password' => 'x']);
$access->statement('select * from letters', false, [], 1);
check($access->encode() === '', 'A person of whom nothing is known');

$wide = [];
for ($i = 0; $i < 50; $i++) {
    $wide["field_$i"] = $i + 1;
}
$wide['ID'] = 72;
$who = $request(static function (): void {}, null, $wide)['who'];
check(array_key_first($who) === 'ID' && $who['ID'] === '72' && $who['field_49'] === '50', 'The id fell outside the first traits');

// Statements about the framework's own tables, and those without records.
foreach (['select * from sessions where id = ?' => false, 'SELECT * FROM "sessions" WHERE id = ?' => false,
    'update `app`.`Sessions` set x = 1' => false, 'insert into cache(k) values (1)' => false, 'delete from public.cache' => false,
    'select * from user_sessions' => true, 'select * from sessions_old' => true, 'select * from "sessions-old"' => true, 'select * from "sessions old"' => true,
    'select * from letters join sessions on 1 = 1' => true, 'with x as (select 1) select * from x' => true, 'without' => false, '/* a */ select 1' => true, '(select * from letters)' => true,
    'begin' => false, 'set names utf8' => false, 'show tables' => false] as $sql => $kept) {
    $access = new Access(['sessions', 'cache']);
    check(($access->statement($sql, false, [], 0) !== null) === $kept, $sql);
}

// The caps. What does not fit is left out and said to be.
$filled = static function (callable $fill): array {
    $access = new Access([]);
    $access->person(['id' => 7]);
    $fill($access);
    $bytes = $access->encode();
    check(strlen($bytes) <= 65536, strlen($bytes) . ' bytes');
    return access($bytes);
};
$got = $filled(static function (Access $access): void {
    for ($i = 0; $i < 48; $i++) {
        $access->statement("select $i", false, [], 0);
        $i % 3 || $access->statement("/* a */ update letters set x = $i", false, [], 1);
    }
});
check(count($got['statements']) === 64 && !$got['partial'] && array_column(array_slice($got['statements'], 0, 4), 'text')
    === ['select 0', '/* a */ update letters set x = 0', 'select 1', 'select 2'], '48 reads and 16 writes');
$got = $filled(static function (Access $access): void {
    for ($i = 0; $i < 60; $i++) {
        check(($access->statement("select $i", false, [], 0) !== null) === $i < 48, "Read $i");
    }
    $access->statement('delete from letters', false, [], 1);
});
check(count($got['statements']) === 49 && $got['statements'][48]['text'] === 'delete from letters' && $got['partial'], 'A write after many reads');
$got = $filled(static function (Access $access): void {
    for ($i = 0; $i < 70; $i++) {
        $access->statement("delete from letters where id = $i", false, [], 1);
    }
});
check(count($got['statements']) === 64 && $got['partial'], '64 writes');
$got = $filled(static function (Access $access): void {
    for ($i = 0; $i < 70; $i++) {
        $at = $access->statement($i % 2 ? "select $i" : 'update letters set x = 1 returning *', false, [], 20);
        for ($j = 0; $at !== null && $j < 20; $j++) {
            check($access->row($at, ['id' => $j]) === $j < 11, 'More rows than count');
        }
    }
});
check(count($got['statements']) === 64 && $got['partial'] && count($got['statements'][63]['rows']) === 12
    && $got['statements'][63]['count'] === 20, 'The cap of statements and rows');
$got = $filled(static function (Access $access): void {
    for ($i = 0; $i < 100; $i++) {
        $access->claim('claim-' . min($i, 31), true, '');
    }
    $access->claim('claim-1', false, 'letters');
});
check(count($got['claims']) === 32 && $got['partial'], 'The cap of claims');
$got = $filled(static function (Access $access): void {
    $access->statement('select ' . str_repeat('x', 65536), false, [], 0);
    $access->statement('select 1', false, [], 0);
});
check(array_column($got['statements'], 'text') === ['select 1'] && $got['partial'], 'A long statement');
$got = $filled(static function (Access $access): void {
    for ($i = 0; $i < 48; $i++) {
        $at = $access->statement('select ' . str_repeat('x', 1000), false, array_fill(0, 5000, 1), 0);
        $access->row($at, array_fill_keys(range('a', 'z'), str_repeat('5', 60)));
    }
    $access->statement('delete from letters', false, [], 1);
});
check(count($got['statements']) > 5 && $got['partial'] && end($got['statements'])['text'] === 'delete from letters', 'The cap of bytes');

// What can only be something leaves as `…`: an amount, a time and a text, wherever a value stands.
$values = ['12.50' => '…', '-3.10' => '…', '1e3' => '…', '.5' => '…', '+1' => '…', '007' => '…', '-0' => '…', '2026-12-31' => '…',
    'Jansen' => '…', 'a b' => '…', "draft\n" => '…', str_repeat('a', 33) => '…', '12' => '12', '-7' => '-7', '0' => '0', 'draft' => 'draft', 'A-1.b' => '…', 'A-1.B:C' => 'A-1.B:C',
    '999999999999999999' => '999999999999999999', '018e8a56-45dd-78e1-b18b-c3d41584c76c' => '018e8a56-45dd-78e1-b18b-c3d41584c76c',
    'cliënt' => 'cliënt', 'ÉÉN' => 'ÉÉN', 'Cliënt' => '…', 'clIËnt' => '…', 'a÷b' => '…', 'A×B' => '…', 'straße' => 'straße', 'ăb' => '…', str_repeat('é', 16) => str_repeat('é', 16),
    str_repeat('é', 17) => '…', '018E8A56-45DD-78E1-B18B-C3D41584C76C' => '018E8A56-45DD-78E1-B18B-C3D41584C76C', 'abcdefghijklmnop12' => 'abcdefghijklmnop12', '1234567890123456.5' => '…'];
$row = array_combine(array_map(static function (int $i): string { return "c$i"; }, range(1, count($values))), array_map('strval', array_keys($values)));
$want = array_combine(array_keys($row), array_values($values));
$got = $filled(static function (Access $access) use ($row): void {
    $access->person($row);
    $access->row($access->statement('select 1', false, $row, 1), $row);
});
ksort($want);
ksort($got['statements'][0]['bound']);
ksort($got['statements'][0]['rows'][0]);
ksort($got['who']);
check($got['statements'][0]['bound'] === $want && $got['statements'][0]['rows'] === [$want]
    && $got['who'] === array_filter($want, static function (string $value): bool { return $value !== '…'; }), 'Forms: ' . json_encode($got));

// Long texts in a statement. Each: the SQL, and what is kept in MySQL's dialect and in the standard's, null for the SQL itself.
[$long, $short] = [str_repeat('x', 65), str_repeat('x', 64)];
$texts = [
    ["select '$long', '$short', ''", "select '…', '$short', ''", "select '…', '$short', ''"],
    ["select 'it''s $long''', 'b'", "select '…', 'b'", "select '…', 'b'"],
    ["select 'a\\'$long', 'b'", "select '…', 'b'", null],
    ["select 'a\\', 'b $long'", null, "select 'a\\', '…'"],
    ['select "' . $long . '" from t', 'select "…" from t', null],
    ["select `$long`, '$long'", "select `$long`, '…'", "select `$long`, '…'"],
    ["select e'\\'$long', E'$long'", "select e'…', E'…'", "select e'…', E'…'"],
    ["select E'\\x41$long', E'\\u0041$long', '$long'", "select E'…', E'…', '…'", "select E'…', E'\\u0041$long', '…'"],
    ["select \$a\$ '$long' \$a\$, \$\$$short\$\$, x\$a\$, '$long'", "select \$a\$ '…' \$a\$, \$\$$short\$\$, x\$a\$, '…'",
        "select \$a\$…\$a\$, \$\$$short\$\$, x\$a\$, '…'"],
    ["select \$1, '$long'", "select \$1, '…'", "select \$1, '…'"],
    ["/* it's */ select '$long' -- it's $long\n, '$long'", "/* it's */ select '…' -- it's $long\n, '…'", "/* it's */ select '…' -- it's $long\n, '…'"],
    ["select 1 # it's\n, '$long'", "select 1 # it's\n, '…'", "select 1 # it's\n, '$long'"],
    ["select 1--'$long'", "select 1--'…'", null],
    ["select /* /* ' */ '$long' */ '$long'", "select /* /* ' */ '…' */ '…'", "select /* /* ' */ '$long' */ '…'"],
    ["select /*!50000 '$long', */ '$long'", "select /*!50000 '…', */ '…'", "select /*!50000 '$long', */ '…'"],
    ["select '$long', 'no end, \"$long\"", "select '…', 'no end, \"$long\"", "select '…', 'no end, \"$long\""],
    ["select '$long' /* no end '$long'", "select '…' /* no end '$long'", "select '…' /* no end '$long'"],
    ["select '" . str_repeat('\\d', 60) . "'", null, "select '…'"], // 60 characters or 120
    ["select '" . str_repeat("''\\\\", 100000) . "'", "select '…'", "select '…'"],
    ["insert into letters (body) values ('" . str_repeat('Dear colleague, ', 20000) . "')", "insert into letters (body) values ('…')",
        "insert into letters (body) values ('…')"],
];
foreach ($texts as [$sql, $mysql, $standard]) {
    foreach ([[true, $mysql], [false, $standard]] as [$dialect, $want]) {
        $got = $filled(static function (Access $access) use ($sql, $dialect): void {
            $access->statement($sql, $dialect, [], 1);
        });
        check($got['statements'][0]['text'] === ($want ?? $sql) && !$got['partial'], ($dialect ? 'MySQL: ' : 'Standard: ') . substr($sql, 0, 200)
            . ' became ' . substr($got['statements'][0]['text'] ?? '', 0, 200));
    }
}

// Every way to fetch gives what PDO alone gives.
$databases = ['sqlite' => static function (array $options = []): PDO {
    return new PDO('sqlite::memory:', null, null, $options);
}];
foreach (['EMBER_TEST_PGSQL' => 'pgsql', 'EMBER_TEST_MYSQL' => 'mysql'] as $variable => $driver) {
    if (!getenv($variable) || !extension_loaded("pdo_$driver")) {
        echo "Skipped access on $driver: set $variable and load pdo_$driver\n";
        continue;
    }
    $url = parse_url(getenv($variable));
    $databases[$driver] = static function (array $options = []) use ($driver, $url): PDO {
        return new PDO("$driver:host={$url['host']};port={$url['port']};dbname=" . substr($url['path'], 1), $url['user'], $url['pass'],
            $options);
    };
}
$fill = static function (PDO $pdo): void {
    $binary = ['pgsql' => 'bytea', 'mysql' => 'longblob'][$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)] ?? 'blob';
    $pdo->exec("create temporary table letters (id integer, doctor_id integer, state varchar(20), body $binary)");
    $pdo->exec("insert into letters values (1, 7, 'draft', 'one'), (2, 7, 'signed', 'two'), (3, 8, null, null)");
};
/** A value that can be compared: streams read, objects as class and properties. */
$plain = static function ($value) use (&$plain) {
    if (is_resource($value)) {
        return ['stream', stream_get_contents($value)];
    }
    if ($value instanceof PDORow) {
        return ['lazy', $value->id, $value->state];
    }
    return is_object($value) ? [get_class($value), array_map($plain, (array) $value)]
        : (is_array($value) ? array_map($plain, $value) : $value);
};
$all = 'select id, doctor_id, state, body from letters order by id';
$two = 'select state, id from letters order by id';
$run = static function (PDO $pdo, string $sql, callable $fetch) {
    $statement = $pdo->prepare($sql);
    $statement->execute();
    return $fetch($statement);
};
// Each: the query, how it is fetched, and how many rows with which columns count.
$names = ['id', 'doctor_id', 'state', 'body'];
$modes = [
    'fetch' => [$all, static function (PDOStatement $s) { return [$s->fetch(), $s->fetch(), $s->fetch(), $s->fetch(), $s->fetch()]; }, 3, $names],
    'fetch default' => [$all, static function (PDOStatement $s) { return [$s->setFetchMode(PDO::FETCH_OBJ), $s->fetch()]; }, 1, $names],
    'fetch class' => [$all, static function (PDOStatement $s) {
        return [$s->setFetchMode(PDO::FETCH_CLASS, Letter::class, ['x']), $s->fetch()];
    }, 1, $names],
    'fetch into' => [$all, static function (PDOStatement $s) {
        $letter = new Letter();
        return [$s->setFetchMode(PDO::FETCH_INTO, $letter), $s->fetch(), $s->fetch() === $letter];
    }, 2, $names],
    'fetch bound' => [$all, static function (PDOStatement $s) {
        $s->bindColumn('state', $state);
        return [$s->fetch(PDO::FETCH_BOUND), $state];
    }, 0, []],
    'fetchObject' => [$all, static function (PDOStatement $s) {
        return [$s->fetchObject(), $s->fetchObject(Letter::class, [1, 2]), $s->fetchObject(Letter::class), $s->fetchObject()];
    }, 3, $names],
    'fetchColumn' => [$all, static function (PDOStatement $s) { return [$s->fetchColumn(), $s->fetchColumn(2), $s->fetchColumn(), $s->fetchColumn()]; },
        0, []],
    'fetchAll' => [$all, static function (PDOStatement $s) { return [$s->fetchAll(), $s->fetchAll()]; }, 3, $names],
    'fetchAll class' => [$all, static function (PDOStatement $s) { return $s->fetchAll(PDO::FETCH_CLASS, Letter::class, ['x']); }, 3, $names],
    'fetchAll props late' => [$all, static function (PDOStatement $s) {
        return $s->fetchAll(PDO::FETCH_CLASS | PDO::FETCH_PROPS_LATE, Letter::class, ['x']);
    }, 3, $names],
    'fetchAll class type' => ["select 'Letter' as kind, id, state from letters order by id", static function (PDOStatement $s) {
        return $s->fetchAll(PDO::FETCH_CLASS | PDO::FETCH_CLASSTYPE);
    }, 3, ['id', 'state']],
    'fetchAll column' => [$all, static function (PDOStatement $s) { return $s->fetchAll(PDO::FETCH_COLUMN, 2); }, 0, []],
    'fetchAll func' => [$all, static function (PDOStatement $s) {
        return $s->fetchAll(PDO::FETCH_FUNC, static function ($id): array { return ['made' => $id]; });
    }, 0, []],
    'fetchAll pairs' => [$two, static function (PDOStatement $s) { return $s->fetchAll(PDO::FETCH_KEY_PAIR); }, 0, []],
    'fetchAll group' => ['select doctor_id, id, state from letters order by id', static function (PDOStatement $s) {
        return $s->fetchAll(PDO::FETCH_GROUP | PDO::FETCH_ASSOC);
    }, 3, ['id', 'state']],
    'fetchAll unique' => ['select id, doctor_id, state from letters order by id', static function (PDOStatement $s) {
        return $s->fetchAll(PDO::FETCH_UNIQUE | PDO::FETCH_ASSOC);
    }, 3, ['doctor_id', 'state']],
    'fetchAll group column' => [$two, static function (PDOStatement $s) { return $s->fetchAll(PDO::FETCH_GROUP | PDO::FETCH_COLUMN); }, 0, []],
    'closeCursor' => [$all, static function (PDOStatement $s) { return [$s->fetch(), $s->closeCursor(), $s->execute(), $s->fetchAll()]; }, 1, $names],
    'two of a name' => ['select a.id, b.id from letters a join letters b on a.id = b.id order by a.id', static function (PDOStatement $s) {
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }, 0, []],
    // A property of the class is no column, and hides that two columns have one name.
    'a property that is no column' => ['select id, state from letters where id in (1, 2, 3) order by id', static function (PDOStatement $s) {
        return $s->fetchAll(PDO::FETCH_CLASS, Letter::class);
    }, 3, ['id', 'state']],
    'columnCount' => [$all, static function (PDOStatement $s) { return [$s->columnCount(), $s->rowCount(), $s->queryString, $s->errorCode()]; }, 0, []],
];
foreach ([PDO::FETCH_ASSOC, PDO::FETCH_BOTH, PDO::FETCH_OBJ, PDO::FETCH_NUM, PDO::FETCH_NAMED, PDO::FETCH_LAZY] as $mode) {
    // With PostgreSQL, whose driver would ask the server for the names of what comes by position, and with the others.
    $named = $mode === PDO::FETCH_NUM ? [0, 3] : ($mode === PDO::FETCH_LAZY ? 0 : 3);
    $modes["fetch $mode"] = [$all, static function (PDOStatement $s) use ($mode, $plain) {
        return [$plain($s->fetch($mode)), $plain($s->fetch($mode, PDO::FETCH_ORI_NEXT)), $plain($s->fetch($mode, PDO::FETCH_ORI_NEXT, 0)), $s->fetch($mode)];
    }, $named, $names];
    if ($mode !== PDO::FETCH_LAZY) {
        $modes["fetchAll $mode"] = [$all, static function (PDOStatement $s) use ($mode) { return $s->fetchAll($mode); }, $named, $names];
    }
}
if (PHP_VERSION_ID >= 80100) {
    $modes['named arguments'] = [$all, static function (PDOStatement $s) {
        return [$s->fetch(...['cursorOffset' => 0, 'mode' => PDO::FETCH_ASSOC]), $s->fetchObject(...['class' => Letter::class,
            'constructorArgs' => ['x']]), $s->fetchAll(...['mode' => PDO::FETCH_NUM])];
    }, [2, 3], $names];
}
$modes['iteration'] = [$all, static function (PDOStatement $s) {
    $out = [];
    foreach ($s as $key => $row) {
        $out[] = [$key, $row];
    }
    return $out;
}, PHP_VERSION_ID >= 80000 ? 3 : 0, $names];
$modes['iteration that stops'] = [$all, static function (PDOStatement $s) {
    foreach ($s as $row) {
        return [$row, $s->fetch()];
    }
}, PHP_VERSION_ID >= 80000 ? 2 : 1, $names];

foreach ($databases as $driver => $connect) {
    foreach ([[], [PDO::ATTR_EMULATE_PREPARES => true], [PDO::ATTR_STRINGIFY_FETCHES => true, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]]
        as $options) {
        [$alone, $watched] = [$connect($options), $connect($options)];
        $fill($alone);
        $fill($watched);
        check((new Client(new Config($agent->path)))->watch($watched), 'Not watched');
        foreach ($modes as $name => [$sql, $fetch, $rows, $columns]) {
            $rows = is_array($rows) ? $rows[(int) ($driver !== 'pgsql')] : $rows;
            $want = $plain($run($alone, $sql, $fetch));
            $got = null;
            $access = $request(static function () use ($run, $watched, $sql, $fetch, $plain, &$got): void {
                $got = $plain($run($watched, $sql, $fetch));
            });
            check($got === $want, "$driver, $name: " . var_export($got, true) . ' is not ' . var_export($want, true));
            $first = $access['statements'][0];
            check($first['text'] === $sql && $first['mysql'] === ($driver === 'mysql'), "$driver, $name: the statement");
            check(count($first['rows']) === $rows && (!$rows || array_keys($first['rows'][0]) === $columns),
                "$driver, $name: rows " . json_encode($first['rows']));
            check($access['partial'] === ($name === 'two of a name'), "$driver, $name: partial");
            check($first['count'] === 3 || $driver === 'sqlite', "$driver, $name: count {$first['count']}");
        }
        // Outside a request.
        check($plain($run($watched, $all, $modes['fetchAll'][1])) === $plain($run($alone, $all, $modes['fetchAll'][1])), 'Outside a request');
    }

    $pdo = $connect([PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $fill($pdo);
    (new Client(new Config($agent->path)))->watch($pdo);
    check((new Client())->watch($pdo), 'Watched twice');

    // Rows in which two columns have one name are left out however they are fetched by name, and the statement counts.
    $same = [[PDO::FETCH_ASSOC], [PDO::FETCH_NAMED], [PDO::FETCH_OBJ], [PDO::FETCH_CLASS, Letter::class], [PDO::FETCH_CLASS, stdClass::class],
        [PDO::FETCH_GROUP | PDO::FETCH_ASSOC], [PDO::FETCH_UNIQUE | PDO::FETCH_ASSOC], [PDO::FETCH_GROUP | PDO::FETCH_CLASS, Letter::class]];
    foreach (['select a.id, b.id from letters a join letters b on a.id = b.id', 'select a.id, b.id, b.state from letters a, letters b where a.id = b.id',
        'select a.id, b.id, b.doctor_id, b.state, b.id from letters a join letters b on a.id = b.id'] as $sql) {
        $access = $request(static function () use ($pdo, $sql, $same): void {
            foreach ($same as $mode) {
                check(count($pdo->query($sql)->fetchAll(...$mode)) > 0, 'No rows');
            }
            foreach ([PDO::FETCH_ASSOC, PDO::FETCH_NAMED, PDO::FETCH_OBJ] as $mode) {
                $pdo->query($sql)->fetch($mode);
            }
            $pdo->query($sql)->fetchObject();
            $pdo->query($sql)->fetchObject(Letter::class);
            $statement = $pdo->query($sql);
            $statement->setFetchMode(PDO::FETCH_INTO, new Letter());
            $statement->fetch();
            foreach ($pdo->query($sql, PDO::FETCH_ASSOC) as $row) {
            }
        });
        check(count($access['statements']) === count($same) + 7 && array_sum(array_column($access['statements'], 'count')) >= 3 * count($same)
            && !array_filter(array_column($access['statements'], 'rows')) && $access['partial'], "$driver: two columns of one name: " . json_encode($access));
    }
    // By position they are all there, where the driver has the names without asking the server for more.
    $access = $request(static function () use ($pdo): void {
        $sql = 'select a.id, b.id, b.state from letters a join letters b on a.id = b.id + 1 order by a.id';
        $pdo->query($sql)->fetchAll(PDO::FETCH_NUM);
        $pdo->query($sql)->fetchAll(PDO::FETCH_BOTH);
        $pdo->query($sql)->fetch(PDO::FETCH_NUM);
        $statement = $pdo->query('select id, state from letters where id < 3 order by id');
        $statement->fetch(PDO::FETCH_NUM);
        $statement->fetch(PDO::FETCH_ASSOC);
        $statement = $pdo->query('select id, state from letters where id < 3 order by id');
        $statement->fetch(PDO::FETCH_OBJ);
        $statement->fetch(PDO::FETCH_NUM);
    });
    $pairs = [[['id', '2'], ['id', '1'], ['state', 'draft']], [['id', '3'], ['id', '2'], ['state', 'signed']]];
    $two = [['id' => '1', 'state' => 'draft'], ['id' => '2', 'state' => 'signed']];
    check(array_column($access['statements'], 'rows') === ($driver === 'pgsql' ? [[], [], [], [], [$two[0]]] : [$pairs, $pairs, [$pairs[0]], $two, $two]),
        "$driver: by position: " . json_encode($access));
    $access = $request(static function () use ($pdo): void {
        @$pdo->query('select * from letters a join (select id, 1 as n from letters) b on a.id = b.id')->fetchAll(PDO::FETCH_CLASS, Extra::class);
    });
    check($access['statements'][0]['rows'] === [] && $access['statements'][0]['count'] === 3, "$driver: a property that is no column");

    // Values, as they are when the statement runs.
    $access = $request(static function () use ($pdo): void {
        $statement = $pdo->prepare('select id, state from letters where doctor_id = ? and id = ?');
        $doctor = 1;
        $statement->bindParam(1, $doctor, PDO::PARAM_INT);
        $statement->bindValue(2, 1, PDO::PARAM_INT);
        $doctor = 7;
        $statement->execute();
        $doctor = 3;
        $statement->fetchAll(PDO::FETCH_ASSOC);
        $statement->bindValue(1, 8, PDO::PARAM_INT);
        check($doctor === 3, 'bindValue() wrote to a variable of the service');
        $statement->execute();
        check($statement->fetch() === false, 'A row that is not there');
        $statement->execute([8, 3]);
        $statement->fetchColumn();
        $named = $pdo->prepare('update letters set state = :state where id = :id');
        $named->bindValue(':state', 'signed');
        $named->bindValue('id', 1, PDO::PARAM_INT);
        $named->execute();
        check($named->rowCount() === 1, 'rowCount()');
        $pdo->query('select id, state from letters where id = 1', PDO::FETCH_ASSOC)->fetch();
        $pdo->query("delete from letters where id = 99");
    });
    $statements = $access['statements'];
    check(array_column($statements, 'bound') === [['7', '1'], ['8', '1'], ['8', '3'], ['id' => '1', 'state' => 'signed'], [], []],
        "$driver: bound " . json_encode($statements));
    check(array_column($statements, 'count') === [1, 0, 1, 1, 1, 0], "$driver: counts " . json_encode(array_column($statements, 'count')));
    check($statements[0]['rows'] === [['id' => '1', 'state' => 'draft']] && $statements[4]['rows'] === [['id' => '1', 'state' => 'signed']],
        "$driver: rows");

    // A failure is the service's, and is not a statement that did something.
    foreach ([PDO::ERRMODE_EXCEPTION, PDO::ERRMODE_SILENT] as $mode) {
        $pdo->setAttribute(PDO::ATTR_ERRMODE, $mode);
        $access = $request(static function () use ($pdo, $mode, $driver): void {
            foreach (['query', 'prepare'] as $method) {
                try {
                    $made = $pdo->$method('select id from nowhere');
                    $made = $made && $method === 'prepare' ? $made->execute() : $made;
                    check($mode === PDO::ERRMODE_SILENT && $made === false, "$driver: no exception from $method");
                } catch (PDOException $e) {
                    check($mode === PDO::ERRMODE_EXCEPTION && strpos($e->getMessage(), 'nowhere') !== false, 'Another exception: ' . $e->getMessage());
                }
            }
            $pdo->query('select id from letters')->fetchAll(PDO::FETCH_ASSOC);
        });
        check(count($access['statements']) === 1 && count($access['statements'][0]['rows']) === 3, "$driver: after a failure");
    }

    // A statement that lives on adds nothing to the next request before it runs there.
    $kept = null;
    $access = $request(static function () use ($pdo, &$kept): void {
        $kept = $pdo->prepare('select id from letters order by id');
        $kept->execute();
        $kept->fetch();
    });
    check(count($access['statements'][0]['rows']) === 1, "$driver: the first request");
    $access = $request(static function () use (&$kept): void {
        check($kept->fetch()['id'] == 2, 'The cursor moved');
    }, null, ['id' => 8]);
    check($access === ['who' => ['id' => '8'], 'statements' => [], 'claims' => [], 'partial' => false], "$driver: leaked " . json_encode($access));
    $kept = null;
    check($request(static function () use ($pdo): void {
        $pdo->query('select 1 as one')->fetch();
    }, null, null) === null, 'Access of nobody');

    // Each server reads what is kept of a statement as it read the statement, but for the long texts.
    $mysql = $driver === 'mysql';
    $literals = array_merge(["'$long'", "'$short'", "''", "'it''s'", "'it''s $long'", "'" . str_repeat("''", 65) . "'", "'" . str_repeat('é', 40) . "'", "/* it's */ '$long'"],
        $mysql ? ["'\\'$long'", '"\'' . $long . '"', "'\\\\'", '"a""b"', "_utf8mb4'$long'", "'" . str_repeat('\\d', 60) . "'", "/*! '$long' */", "/*!50000 '\\\\' */"] : [],
        $driver === 'pgsql' ? ["E'\\'$long'", "e'\\\\'", "E'\\u0041$long'", "'\\'", "\$a\$ '$long' \$\$ \$a\$", "\$\$'\$\$", "/* /* ' */ */ '$long'", "U&'$long'"] : []);
    $sql = 'select ' . implode(', ', array_map(static function (int $i, string $literal): string {
        return "$literal as c$i";
    }, array_keys($literals), $literals)) . " -- it's\n";
    $access = $request(static function () use ($pdo, $sql): void {
        $statement = $pdo->prepare($sql, [PDO::ATTR_EMULATE_PREPARES => false]);
        $statement->execute();
    });
    $kept = $access['statements'][0]['text'];
    $before = $pdo->query($sql)->fetch(PDO::FETCH_NUM);
    foreach ($pdo->query($kept)->fetch(PDO::FETCH_NUM) as $i => $value) {
        $changed = strlen($before[$i]) > 64 && $literals[$i][0] . $literals[$i][3] !== 'Eu';
        check($value === ($changed ? '…' : $before[$i]), "$driver: $literals[$i] became $value");
    }

    // What cannot be watched stays as it is.
    $own = $connect([PDO::ATTR_STATEMENT_CLASS => [OwnStatement::class]]);
    check(!(new Client(new Config($agent->path)))->watch($own) && get_class($own->query('select 1')) === OwnStatement::class, 'Another statement class');
    $persistent = $connect([PDO::ATTR_PERSISTENT => true]);
    check(!(new Client(new Config($agent->path)))->watch($persistent) && get_class($persistent->query('select 1')) === PDOStatement::class, 'Persistent');
    foreach ([new Config($agent->path, 65536, [], false), new Config($agent->path, 65536, [], true, '', '', '', '', '', '', '', '', '', '', false)] as $off) {
        $plainPdo = $connect();
        check(!(new Client($off))->watch($plainPdo) && get_class($plainPdo->query('select 1')) === PDOStatement::class, 'Watched when off');
    }
    check($request(static function () use ($pdo): void {
        $pdo->query('select 1');
    }, $off) === null, 'Access when off');
    if ($driver === 'pgsql') {
        $access = $request(static function () use ($pdo): void {
            $row = $pdo->query('select body from letters where id = 1')->fetch(PDO::FETCH_ASSOC);
            check(stream_get_contents($row['body']) === 'one', 'The stream was read');
        });
        check($access['statements'][0]['rows'] === [['body' => '…']], 'A stream');
    }
    if ($driver === 'mysql') {
        $access = $request(static function () use ($pdo): void {
            $statement = $pdo->query('select id from letters; select state from letters');
            $statement->fetch(PDO::FETCH_ASSOC);
            check($statement->nextRowset() && $statement->fetch(PDO::FETCH_ASSOC) === ['state' => 'signed'], 'nextRowset()');
            $statement->closeCursor();
            $pdo->setAttribute(1000, false); // unbuffered
            $statement = $pdo->query('select id from letters order by id');
            foreach ($statement->fetchAll(PDO::FETCH_ASSOC) as $row) {
                check(isset($row['id']), 'Unbuffered');
            }
        });
        check(count($access['statements'][0]['rows']) === 1 && $access['statements'][1]['count'] === 3
            && count($access['statements'][1]['rows']) === 3, 'Rowsets ' . json_encode($access));
    }
    echo 'Verified ', count($modes), ' ways to fetch on ', $driver, "\n";
}

// mysqli.
if (isset($databases['mysql']) && extension_loaded('mysqli')) {
    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    $url = parse_url(getenv('EMBER_TEST_MYSQL'));
    $db = new Mysqli($url['host'], $url['user'], $url['pass'], substr($url['path'], 1), $url['port']);
    $db->query("create temporary table letters (id integer, state varchar(20))");
    $db->query("insert into letters values (1, 'draft'), (2, 'signed')");
    $rows = [['id' => '1', 'state' => 'draft'], ['id' => '2', 'state' => 'signed']];
    $typed = [['id' => 1, 'state' => 'draft'], ['id' => 2, 'state' => 'signed']];
    $access = $request(static function () use ($db, $rows, $typed): void {
        check($db->query('select * from letters')->fetch_all(MYSQLI_ASSOC) === $rows, 'mysqli: rows');
        $unbuffered = $db->query('select * from letters', MYSQLI_USE_RESULT);
        check($unbuffered->fetch_all(MYSQLI_ASSOC) === $rows, 'mysqli: unbuffered rows');
        $unbuffered->free();
        $db->real_query('select * from letters');
        check($db->store_result()->fetch_all(MYSQLI_ASSOC) === $rows, 'mysqli: stored rows');
        $db->real_query('update letters set state = "x" where id = 9');
        $statement = $db->prepare('select * from letters where id >= ? and state <> ?');
        [$id, $state] = [0, 'none'];
        $statement->bind_param('is', $id, $state);
        $id = 1;
        $statement->execute();
        check($statement->get_result()->fetch_all(MYSQLI_ASSOC) === $typed, 'mysqli: prepared rows');
        $statement->execute();
        $statement->bind_result($one, $two);
        check($statement->fetch() && [$one, $two] === [1, 'draft'], 'mysqli: bound result');
        $statement->close();
        $update = $db->prepare('update letters set state = ? where id = 2');
        $update->bind_param('s', $state);
        $update->execute();
        check($update->affected_rows === 1, 'mysqli: affected rows');
        try {
            $db->query('select id from nowhere');
            check(false, 'mysqli: no exception');
        } catch (mysqli_sql_exception $e) {
        }
        $db->query('update letters set state = "signed" where id = 2');
    });
    $twice = $request(static function () use ($db): void {
        $sql = 'select a.id, b.id from letters a join letters b on a.id = b.id';
        $db->query($sql)->fetch_all();
        $db->query($sql)->fetch_object(Letter::class);
        $db->real_query($sql);
        $db->store_result();
        $statement = $db->prepare($sql);
        $statement->execute();
        $statement->get_result();
    });
    check(array_column($twice['statements'], 'count') === [2, 2, 2, 2] && !$twice['partial']
        && array_column($twice['statements'], 'rows') === array_fill(0, 4, [[['id', '1'], ['id', '1']], [['id', '2'], ['id', '2']]]),
        'mysqli: two columns of one name: ' . json_encode($twice));
    check(array_map(static function (array $s): array {
        return [$s['bound'], $s['count'], $s['rows']];
    }, $access['statements']) === [[[], 2, $rows], [[], 0, []], [[], 2, $rows], [[], 0, []], [['1', 'none'], 2, $rows],
        [['1', 'none'], 0, []], [['none'], 1, []], [[], 1, []]], 'mysqli: ' . json_encode($access));
    echo "Verified access through mysqli\n";
}

// What the service says itself; the last person wins, and a job has no access.
$pdo = $databases['sqlite']();
$access = $request(static function (Client $client): void {
    ember_set_person(['id' => 9, 'role' => 'admin']);
    ember_claim('sign', false, 'letters');
    $client->claim('view', true);
    $client->ignoreTables(['Sessions']);
    $client->statement('select * from sessions', [], 0, [], false);
    $client->statement('select id from letters where id = :id', ['id' => 5], 1, [['id' => 5]], true, 1);
});
check($access === ['who' => ['id' => '9', 'role' => 'admin'], 'statements' => [['text' => 'select id from letters where id = :id',
    'mysql' => true, 'bound' => ['id' => '5'], 'count' => 1, 'rows' => [['id' => '5']]]],
    'claims' => [['sign', false, 'letters'], ['view', true, '']], 'partial' => false], 'By hand: ' . json_encode($access));
$access = $request(static function (Client $client): void {
    $client->statement('select * from letters a join letters b on true', [], 1, [['id' => 5]], false, 2);
});
check($access['statements'][0]['rows'] === [] && $access['statements'][0]['count'] === 1 && $access['partial'], 'Two columns of one name');
check($request(static function (): void {
    Client::current()->setPerson(null);
}) === null, 'A person who was forgotten');
$client = new Client(new Config($agent->path));
$client->startScope(false);
check(Client::access() === null, 'A job collects');
$client->finish();
$agent->capture();
ember_set_person(['id' => 1]);
ember_claim('nothing', true);

// Too large for a datagram: access goes first, then the body.
$client = new Client(new Config($agent->path, 200000));
$client->startScope();
$client->setPerson(['id' => 7]);
for ($i = 0; $i < 48; $i++) {
    $client->statement('select ' . str_repeat('x', 1300), [], 0, [], false);
}
$client->finishHttp($get, str_repeat('b', 150000), 200, 0);
$event = fields($agent->capture()['events'][0]);
check(!isset($event[23]) && strpos($event[9][3], 'bbbb') !== false, 'Access did not go first');

// A whole request of PHP's own server, whose response is not touched.
$server = new Server($agent);
check($server->run('$pdo = new PDO("sqlite::memory:"); Ember\Client::current()->watch($pdo); ember_set_principal("wp:user:3"); ember_set_person(["id" => 3]);
    foreach ($pdo->query("select 5 as id") as $row) { echo $row["id"]; }') === '200', 'The request failed');
$event = fields($agent->capture()['events'][0]);
$access = access($event[23][0]);
check($event[11][0] === 'wp:user:3' && $access['who'] === ['id' => '3'] && $access['statements'][0]['text'] === 'select 5 as id',
    'The web server lost the principal, person or statement');
$server = null;
echo 'Verified access on PHP ', PHP_VERSION, "\n";
