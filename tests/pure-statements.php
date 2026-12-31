<?php
// Accesses for the pure producer's tests: protojson encoded, and as many as one likes made from the grammar of statements.
declare(strict_types=1);

use Ember\Protobuf as Pb;

/** A protojson Access, encoded. */
function encoded(array $access): string
{
    $cell = static fn(array $c): string => match (true) {
        isset($c['truth']) => "\x08" . chr((int) $c['truth']),
        isset($c['number']) => "\x10" . Pb::varint(((int) $c['number'] << 1) ^ ((int) $c['number'] >> 63)),
        isset($c['text']) => Pb::bytes(3, $c['text']),
        default => '',
    };
    $rows = static fn(int $tag, ?array $rows): string => $rows === null ? '' : Pb::bytes($tag,
        implode('', array_map(static fn(string $name): string => Pb::bytes(1, $name), $rows['columns'] ?? []))
        . implode('', array_map(static fn(array $c): string => Pb::bytes(2, $cell($c)), $rows['cells'] ?? [])));
    $out = $rows(1, $access['who'] ?? null);
    foreach ($access['statements'] ?? [] as $s) {
        $out .= Pb::bytes(2, Pb::str(1, $s['text'] ?? '') . Pb::uint(2, (int) ($s['mysql'] ?? false))
            . implode('', array_map(static fn(array $c): string => Pb::bytes(3, $cell($c)), $s['bound'] ?? []))
            . implode('', array_map(static fn(string $name): string => Pb::bytes(4, $name), $s['names'] ?? []))
            . Pb::uint(5, (int) ($s['count'] ?? 0)) . $rows(6, $s['rows'] ?? null));
    }
    foreach ($access['claims'] ?? [] as $c) {
        $out .= Pb::bytes(3, Pb::str(1, $c['name'] ?? '') . Pb::uint(2, (int) ($c['allowed'] ?? false)) . Pb::str(3, $c['kind'] ?? ''));
    }
    return $out . Pb::uint(4, (int) ($access['partial'] ?? false));
}

/** Makes requests of a person and what they did with records of a few tables; the same ones for the same seed. */
final class Statements
{
    private const NAMES = ['id', 'id', 'id', 'owner_id', 'owner_id', 'state', 'state', 'kind', 'note', 'email', 'Role', 'api_token', 'userPwd', 'order',
        'user', 'a.b', 'prénom', 'pin', 'diagnosis', '7', 'value', 'otpCode'];
    private const TABLES = ['letters', 'letters', 'letters', 'Letters', 'users', 'notes', 'order', 'a.b', 'shop.letters', 'public.notes'];
    private const ALIASES = ['l', 'L', 'x', 'letters', 'p', 'Set'];
    private const TEXTS = ['draft', 'sent', 'DRAFT', 'Jansen', '', "''", 'cliënt', 'CLIËNT', 'a÷b', 'à', '12.50', '7', '5', '0', '-9', '-10', '10', '007',
        '1234567890123456789', '018e8a56-45dd-78e1-b18b-c3d41584c76c', '018E8A56-45DD-78E1-B18B-C3D41584C76C', 'abcdefghijklmnop12', "it's", 'a b', 'NULL',
        'é1.é:é-é_é', 'éééééééééééééééé', 'ééééééééééééééééé', 'x\\', 'true', "\u{1f600}", '-0', '-', 'id'];
    private const NUMBERS = [0, 1, 5, 5, 6, 7, 7, 8, 9, -9, -10, 10, 12, 1234567890123456789, -999999999999999999, PHP_INT_MIN];

    private Random\Randomizer $random;
    private bool $mysql = false;
    /** @var list<array> values sent beside the statement being made */
    private array $bound = [];
    /** @var list<string> and their names, when it uses names */
    private array $names = [];
    private int $holder = 0;
    private int $depth = 0;

    public function __construct(int $seed)
    {
        $this->random = new Random\Randomizer(new Random\Engine\Xoshiro256StarStar($seed));
    }

    private function pick(array $of): mixed
    {
        return $of[$this->random->getInt(0, count($of) - 1)];
    }

    /** Once in $n times. */
    private function once(int $n): bool
    {
        return $this->random->getInt(1, $n) === 1;
    }

    private function many(int $from, int $to, callable $make, string $between = ', '): string
    {
        return implode($between, array_map(static fn(): string => $make(), range(1, $this->random->getInt($from, $to))));
    }

    private function cell(): array
    {
        return match ($this->random->getInt(0, 9)) {
            0 => [],
            1 => ['truth' => $this->once(2)],
            2, 3, 4, 5 => ['number' => (string) $this->pick(self::NUMBERS)],
            default => ['text' => $this->pick(self::TEXTS)],
        };
    }

    private function quoted(string $name): string
    {
        $quote = $this->mysql ? '`' : '"';
        return $quote . str_replace($quote, $quote . $quote, $name) . $quote;
    }

    private function name(): string
    {
        $name = $this->pick(self::NAMES);
        return match ($this->random->getInt(0, 9)) {
            0, 1 => $this->quoted($name),
            2 => strtoupper($name),
            3 => $this->pick(self::ALIASES) . '.' . $name,
            4 => $this->pick(['letters', 'l', '"l"', '`l`', 'Letters']) . '.' . $name,
            default => $name,
        };
    }

    private function literal(string $text): string
    {
        $text = str_replace("'", "''", $this->mysql ? str_replace('\\', '\\\\', $text) : $text);
        return $this->pick($this->mysql ? ["'$text'", "'$text'", "_utf8mb4'$text'"] : ["'$text'", "'$text'", "\$\$$text\$\$", "N'$text'"]);
    }

    private function value(): string
    {
        ++$this->depth;
        $value = match ($this->depth > 12 ? 0 : $this->random->getInt(0, 19)) {
            0, 1, 2, 3 => (string) $this->pick(self::NUMBERS),
            4, 5, 6 => $this->literal($this->pick(self::TEXTS)),
            7, 8, 9, 10, 11 => $this->placeholder(),
            12 => 'NULL',
            13 => $this->pick(['true', 'FALSE']),
            14 => '(' . $this->value() . ')',
            15 => $this->mysql ? 'convert(' . $this->value() . $this->pick([', char)', ' using utf8mb4)', ')'])
                : $this->value() . $this->pick(['::text', '::int[]', '::pg_catalog.varchar(20)', '::numeric(10, 2)', '::text::"State"']),
            16 => 'CAST(' . $this->value() . ' AS ' . $this->pick(['int', 'char(3)', 'decimal(10, 2)']) . ')',
            17 => $this->pick(['coalesce', 'IFNULL', 'lower']) . '(' . $this->value() . ', ' . $this->pick([$this->name(), $this->value()]) . ')',
            18 => $this->name() . $this->pick([' + 1', ' || \'x\'', '']),
            default => $this->pick(['now()', 'DEFAULT', "date '2026-12-31'", '(select max(id) from users)', "extract(year from note)", '1 + 2', '@who', '.5', '1e3', '0x1F']),
        };
        --$this->depth;
        return $value;
    }

    private function placeholder(): string
    {
        if ($this->once(12)) {
            return $this->pick(['$9', '?', ':none', '$0', '$1_0', '$99999999999999999999']); // more than are sent, or none
        }
        if ($this->holder === 2 && $this->names && $this->once(3)) {
            return ':' . $this->pick($this->names);
        }
        $this->bound[] = $this->cell();
        if ($this->holder === 2) {
            $this->names[] = $this->pick(['id', 'state', 'order', 'v' . count($this->bound)]);
            return ':' . end($this->names);
        }
        return $this->holder === 1 ? '$' . count($this->bound) : '?';
    }

    private function condition(): string
    {
        ++$this->depth;
        $condition = match ($this->depth > 10 ? 0 : $this->random->getInt(0, 21)) {
            0, 1, 2, 3, 4 => $this->name() . $this->pick([' = ', '=', ' = ', '= ']) . $this->value(),
            5, 6 => 'id = ' . $this->pick([5, 5, 6, 7, "'5'", $this->placeholder()]),
            7 => $this->name() . $this->pick([' IS NULL', ' is not null', ' <=> NULL', ' <=> ' . $this->value(), ' is null and 1']),
            8, 9 => $this->name() . ' in (' . $this->many(1, 4, $this->value(...)) . ')',
            10 => 'id IN (5, ' . $this->many(1, 3, fn(): string => (string) $this->pick([5, 6, 7, 'NULL', "'8'"])) . ')',
            11, 12, 13 => $this->condition() . $this->pick([' and ', ' AND ', ' && ']) . $this->condition(),
            14 => $this->condition() . $this->pick([' or ', ' XOR ', ' || ']) . $this->condition(),
            15, 16 => '(' . $this->condition() . ')',
            17 => str_repeat('(', $n = $this->random->getInt(5, 9)) . $this->condition() . str_repeat(')', $n),
            18 => $this->name() . $this->pick([' <> ', ' > ', ' like ', ' NOT IN ']) . '(' . $this->value() . ')',
            19 => 'exists (' . $this->query() . ')',
            20 => $this->name() . ' in (' . $this->query() . ')',
            default => $this->pick(['not ', '']) . $this->value() . ' = ' . $this->name(),
        };
        --$this->depth;
        return $condition;
    }

    private function table(): string
    {
        $table = $this->pick(self::TABLES);
        $table = match ($this->random->getInt(0, 9)) {
            0, 1 => $this->quoted($table),
            2 => "[$table]",
            3 => strtoupper($table),
            4 => $this->mysql ? $table : $this->pick(["ONLY $table", "only ($table)", "\"public\".\"$table\""]),
            default => $table,
        };
        return $table . $this->pick(['', '', '', ' as ' . $this->pick(self::ALIASES), ' ' . $this->pick(self::ALIASES), ' AS "l"', ' as `l`']);
    }

    private function item(): string
    {
        return $this->pick(['*', '*', 'l.*', $this->name(), $this->name(), $this->name(), $this->name() . ' as ' . $this->pick(['d', 'state', '"D"', 'role', 'n']),
            $this->name() . ' ' . $this->pick(['d', 'owner_id']), 'count(*)', 'count(*) as n', $this->value(), $this->value() . ' as d', 'upper(' . $this->name() . ')',
            'coalesce(' . $this->name() . ', ' . $this->name() . ')', 'max(diagnosis) d', 'distinct ' . $this->name(), 'count(distinct ' . $this->name() . ')',
            'extract(year from ' . $this->name() . ') as y', 'case when ' . $this->name() . ' = 1 then api_token else state end as state']);
    }

    private function query(): string
    {
        ++$this->depth;
        $from = $this->depth > 6 || !$this->once(8) ? $this->table() : '(' . $this->query() . ') ' . $this->pick(['d', 'as x', '']);
        $query = $this->pick(['select ', 'SELECT ', 'select distinct ', 'select all ']) . $this->many(1, 3, $this->item(...)) . $this->pick([' from ', ' FROM ']) . $from
            . ($this->once(4) ? $this->pick([', ', ' join ', ' left join ', ' STRAIGHT_JOIN ', ' cross join lateral ']) . $this->table()
                . $this->pick([' on ' . $this->name() . ' = ' . $this->name(), ' using (id)', '']) : '')
            . ($this->once(6) ? '' : $this->pick([' where ', ' WHERE ']) . $this->condition())
            . $this->pick(['', '', '', ' limit 1', ' order by id desc', ' group by state having count(*) > 1', ' FOR UPDATE', ' lock in share mode', ' offset 3', ' into x'])
            . ($this->once(20) ? $this->pick([' union ', ' UNION ALL ', ' except ', ' intersect ']) . 'select * from notes' : '');
        --$this->depth;
        return $query;
    }

    private function set(): string
    {
        return $this->many(1, 3, fn(): string => $this->name() . $this->pick([' = ', '=']) . $this->value());
    }

    private function returning(): string
    {
        return $this->once(4) ? ' returning ' . $this->many(1, 3, $this->item(...)) : '';
    }

    private function sql(): string
    {
        $sql = match ($this->random->getInt(0, 9)) {
            0, 1, 2, 3 => $this->query(),
            4, 5, 6 => $this->pick(['update ', 'UPDATE ', $this->mysql ? 'update low_priority ignore ' : 'update only ']) . $this->table()
                . ($this->once(8) ? $this->pick([', ', ' join ']) . $this->table() . $this->pick([' using (id)', '']) : '')
                . $this->pick([' set ', ' SET ']) . $this->set() . ($this->once(8) ? ' from ' . $this->table() : '')
                . ($this->once(8) ? '' : ' where ' . $this->condition()) . $this->returning() . $this->pick(['', '', ' limit 1', ' order by id']),
            7 => $this->pick(['delete from ', 'DELETE FROM ', $this->mysql ? 'delete quick from ' : 'delete from only ']) . $this->table()
                . ($this->once(8) ? ' using ' . $this->table() : '') . ($this->once(8) ? '' : ' where ' . $this->condition()) . $this->returning(),
            default => $this->pick(['insert into ', 'INSERT INTO ', 'replace into ', 'insert ignore into ', 'insert ']) . $this->table() . match ($this->random->getInt(0, 7)) {
                0 => ' set ' . $this->set() . $this->pick(['', ' as new on duplicate key update id = 1']),
                1 => ' (' . $this->many(1, 3, $this->name(...)) . ') ' . $this->query(),
                2 => ' values (' . $this->many(1, 3, $this->value(...)) . ')',
                default => $this->pick([' (', '(']) . $this->many(1, 4, $this->name(...)) . ') ' . $this->pick(['values ', 'VALUES', 'value ', 'overriding system value values '])
                    . $this->many(1, 3, fn(): string => '(' . $this->many(1, 4, $this->value(...)) . ')'),
            } . $this->pick(['', '', ' on conflict do nothing', ' on conflict (id) do update set state = \'x\'', ' ON DUPLICATE KEY UPDATE state = values(state)']) . $this->returning(),
        };
        $sql = match ($this->random->getInt(0, 24)) {
            0 => "($sql)",
            1 => "$sql;",
            2 => "/* it's */ $sql -- done",
            3 => str_repeat('(', 9) . $sql . str_repeat(')', 9),
            4 => $this->pick(["$sql; select 1", "($sql", "$sql 'no end", "($sql) union select * from notes", "with x as ($sql) select 1", 'begin', '']),
            default => $sql,
        };
        // What no grammar makes: a piece of it left out, said twice or elsewhere.
        for ($n = $this->once(3) ? $this->random->getInt(1, 3) : 0; $n > 0; --$n) {
            $words = preg_split('/( +|[(),.=])/', $sql, -1, PREG_SPLIT_DELIM_CAPTURE);
            $at = $this->random->getInt(0, count($words) - 1);
            $words[$at] = $this->pick(['', $words[$at] . $words[$at], $this->pick($words), $this->pick(['(', ')', ',', '.', ' set ', ' from ', ' and ', '*', '[', ']', '::', ' select '])]);
            $sql = implode('', $words);
        }
        return $sql;
    }

    private function statement(): array
    {
        [$this->mysql, $this->bound, $this->names, $this->holder] = [$this->once(2), [], [], $this->random->getInt(0, 2)];
        $sql = $this->sql();
        $statement = ['text' => $sql, 'mysql' => $this->mysql, 'bound' => $this->bound, 'names' => $this->names, 'count' => (string) $this->pick([0, 1, 1, 1, 1, 2, 2, 3, 20])];
        if ($this->once(3) && !preg_match('/^\W*select/i', $sql)) {
            return $statement;
        }
        $columns = [];
        for ($n = $this->random->getInt(0, 7); $n > 0; --$n) {
            $columns[] = $this->once(4) ? $this->pick(['d', 'D', 'n', 'STATE', 'count(*)', 'max', 'y', 'odd name', 'x+1', '?column?', "it's", 'Owner_ID', 'apiToken', '5', ''])
                : $this->pick(self::NAMES);
        }
        $cells = [];
        for ($n = count($columns) * $this->pick([0, 1, 1, 2, 3, 14]) + (int) $this->once(20); $n > 0; --$n) {
            $cells[] = $this->cell();
        }
        // Rows of a few records only, so that one is met again.
        foreach ($columns as $at => $column) {
            for ($n = $at; $column === 'id' && $n < count($cells); $n += count($columns)) {
                $cells[$n] = $this->pick([['number' => (string) $this->random->getInt(5, 8)], ['text' => '5'], $cells[$n]]);
            }
        }
        return $statement + ['rows' => ['columns' => $columns, 'cells' => $cells]];
    }

    /** A protojson Access. */
    public function access(): array
    {
        $who = ['id' => ['number' => (string) $this->random->getInt(5, 8)]];
        for ($n = $this->random->getInt(0, 6); $n > 0; --$n) {
            $who[$this->pick(['practice_id', 'role', 'ROLE', 'state', 'd', 'boss', 'email', 'password', 'apiKey', 'prénom', '1+1', 'a.b', 'draft', 'active', 'ID', '_x-$'])] = $this->cell();
        }
        $statements = [];
        for ($n = $this->random->getInt(1, 8); $n > 0; --$n) {
            $statements[] = $this->statement();
        }
        return ['who' => ['columns' => array_map('strval', array_keys($who)), 'cells' => array_values($who)], 'statements' => $statements,
            'claims' => $this->once(5) ? [['name' => 'sign', 'allowed' => $this->once(2), 'kind' => $this->pick(['', 'letters', "a\n"])]] : [],
            'partial' => $this->once(20)];
    }
}
