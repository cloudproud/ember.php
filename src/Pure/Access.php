<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Otlp;
use Ember\Protobuf as Pb;
use UnexpectedValueException;

/**
 * detect::access (docs/contract.md, "Access"): what a request did with which records, and for whom. Of the values it leaves
 * their forms and keyed hashes. Function by function as in Rust, in its order and with its names; `Seen::of` is `cell()`,
 * `Seen::text` is `seen()` and `Text::new` is `statement()`: this object holds the statement being read. A value is
 * `[form, text]`, with the text only where equal values matter, and null for NULL. A record is its values by column, of which PHP
 * makes the names of digits integers.
 *
 * @internal
 */
final class Access
{
    private const MAX_STATEMENTS = 64;
    private const MAX_ROWS = 12;
    private const MAX_BOUND = 1024;
    private const MAX_CLAIMS = 32;
    private const MAX_WHO = 32;
    private const MAX_TOUCHED = 32;
    private const MAX_COLUMNS = 48;
    private const MAX_RECORDS = 24;
    private const MAX_VALUES = 255;
    private const MAX_NAME = 128;
    /** A longer statement is left out, as is one with more parentheses within each other or more tables. */
    private const MAX_SQL = 64 << 10;
    private const MAX_NESTED = 64;
    private const MAX_TABLES = 64;
    /** Parentheses around a condition or a value: what lies deeper is not read. */
    private const MAX_DEPTH = 8;
    /** Names of a statement times its tables that are compared with the rules; one with more may name anything. */
    private const MAX_NAMED = 16 << 10;
    /** Bytes of a name that PostgreSQL gives back. */
    private const MAX_LABEL = 63;

    // Did
    private const READ = 1;
    private const CREATED = 2;
    private const CHANGED = 3;
    private const DELETED = 4;
    private const DEEDS = ['SELECT' => self::READ, 'DELETE' => self::DELETED, 'UPDATE' => self::CHANGED, 'INSERT' => self::CREATED,
        'REPLACE' => self::CREATED];

    // Form
    private const EMPTY = 1;
    private const NO = 2;
    private const YES = 3;
    private const WORD = 4;
    private const NUMBER = 5;
    private const KEY = 6;
    private const OTHER = 7;

    private const NOTHING = [self::EMPTY, ''];
    /** An empty text, which SQL tells from NULL. */
    private const BLANK = [self::EMPTY, "''"];
    private const SOMETHING = [self::OTHER, ''];
    /** The answers that say that there is no record. */
    private const NONE = [null, self::BLANK, [self::NO, ''], [self::NUMBER, '0'], [self::WORD, 'f'], [self::WORD, 'false']];
    /** Letters are those without an accent and those of Latin-1 with one, but `×` and `÷`. */
    private const WORDS = '/^(?:(?:[a-z]|\xc3[\x9f-\xb6\xb8-\xbf])(?:[a-z0-9_.:-]|\xc3[\x9f-\xb6\xb8-\xbf])*+'
        . '|(?:[A-Z]|\xc3[\x80-\x96\x98-\x9e])(?:[A-Z0-9_.:-]|\xc3[\x80-\x96\x98-\x9e])*+)$/D';

    // Sets of words and operators, as {@see self::outside()} takes them.
    private const COMMA = [',' => 1];
    /** What ends a condition or a list of tables, but for some uses of `FOR` ({@see self::ends()}), and the latter with `WHERE`. */
    private const ENDS = ['GROUP' => 1, 'ORDER' => 1, 'LIMIT' => 1, 'RETURNING' => 1, 'OFFSET' => 1, 'HAVING' => 1, 'UNION' => 1, 'EXCEPT' => 1,
        'INTERSECT' => 1, 'FOR' => 1, 'WINDOW' => 1, 'FETCH' => 1, 'LOCK' => 1, 'INTO' => 1];
    private const ENDS_TABLES = self::ENDS + ['WHERE' => 1];
    /** What goes on with a list of tables. */
    private const ANOTHER = [',' => 1, 'JOIN' => 1, 'STRAIGHT_JOIN' => 1, 'USING' => 1];
    private const JOIN = ['JOIN' => 1, 'STRAIGHT_JOIN' => 1];
    /** What ends the condition of one that is joined. */
    private const JOINED = [',' => 1, 'LEFT' => 1, 'INNER' => 1, 'CROSS' => 1, 'NATURAL' => 1];
    /** What makes one of them a query. */
    private const QUERY = ['SELECT' => 1, 'VALUES' => 1];
    /** What can stand before what is selected. */
    private const HOW = ['ALL', 'DISTINCTROW', 'HIGH_PRIORITY', 'STRAIGHT_JOIN', 'SQL_SMALL_RESULT', 'SQL_BIG_RESULT', 'SQL_BUFFER_RESULT',
        'SQL_CACHE', 'SQL_NO_CACHE', 'SQL_CALC_FOUND_ROWS'];

    // Where a column is from (`Of`): the main table, that or another one, or a query or a call that made it. Of another table it
    // is the kind of that, a string.
    private const MAIN = 1;
    private const ANY = 2;
    private const MADE = 3;

    // One of what a statement gives back (`Item`): `*` or `p.*` with where it is from; the name under which a column comes back, its
    // own and where that is from; or an expression, with its name where the statement gives it one.
    private const ALL = 0;
    private const COLUMN = 1;
    private const EXPRESSION = 2;

    // What a query answers of the records that it looks for (`Answer`).
    /** Which they are. */
    private const RECORDS = 0;
    /** Only whether there is any: `SELECT EXISTS (…)`, whose query stands here for all of it, and `SELECT count(*)`. */
    private const WHETHER = 1;
    /** As before, but for a no: `SELECT count(column)` leaves out those in which that is empty. */
    private const SOME = 2;

    // A part of a condition that is no comparison with a value, and what it asks of the records that it selects (`Rest`): with it a column,
    // and for the last where that is from and of which table it names a record.
    /** That this column holds something. */
    private const FILLED = 0;
    /** That this one holds a time that is still to come, or not longer ago than another. */
    private const SINCE = 1;
    /** That a record of another table is the one that those of a table name in this column. */
    private const LINKS = 2;

    // The statement being read (`Text`).
    /** @var list<array{int,string,string}> {@see Sql::tokens()} */
    private array $t = [];
    /** 0, and no kind, of one that says nothing of records. */
    private int $did = 0;
    /** @var array{string,?string} what the rest calls the main table, and its kind; a query, a call and a table that gives its columns
     *     other names have none (`Source`) */
    private array $main = ['', null];
    /** @var array{?array{string,?string},array<?string>,int|string,?array} with those beside it, {@see self::scope()} */
    private array $scope = [['', null], [], self::MAIN, null];
    /** Where the main table of an `INSERT` ends. */
    private int $end = 0;
    /** @var list<int> of each token, how many `?` came before it */
    private array $asked = [];
    /** @var array<int> of each parenthesis that opens, behind the one that closes it */
    private array $closed = [];
    private bool $mysql = false;
    /** @var list<?array{int,string}> the values sent beside it */
    private array $bound = [];
    /** @var array<int> the places of those with a name */
    private array $names = [];
    private int $count = 0;
    /** @var list<string> the names of what came back */
    private array $labels = [];
    /** @var list<string> and row by row the encoded values */
    private array $cells = [];
    /** It brings queries together (`UNION`): nothing says which of them a row is from. */
    private bool $several = false;
    private int $answer = self::RECORDS;
    /** It gives a row whether there are any or not: `SELECT max(at)`. */
    private bool $made = false;
    /** @var array<?bool> the names in it, each with whether it is hidden once that was asked, else null */
    private array $said = [];
    /** @var array<true> and the tables */
    private array $tables = [];
    /** @var list<array> what the outermost list selects, or a change returns */
    private array $items = [];
    /** @var ?array<true> the names behind its `ORDER BY`, once they were asked for */
    private ?array $sorted = null;

    /** @var array<bool> what {@see self::sensitive()} said during this request */
    private array $sensitive = [];
    /** What stands before each thing that the person met: their `id`. '' without one that names. */
    private string $me = '';
    /** @var array<int> {@see self::met()} of this request */
    private array $met = [];

    public function __construct(private readonly Hashes $hash, private readonly Redaction $redaction)
    {
    }

    // Values

    private static function utf8(#[\SensitiveParameter] string $text): string
    {
        // Rust refuses the whole event too.
        return preg_match('//u', $text) ? $text : throw new UnexpectedValueException('Invalid text in access');
    }

    /** @return ?array{int,string} */
    private static function cell(#[\SensitiveParameter] string $cell): ?array
    {
        // As the SDK sends nearly all: one short text.
        $n = strlen($cell) - 2;
        if ($n >= 0 && $n < 128 && $cell[0] === "\x1a" && ord($cell[1]) === $n) {
            return self::seen(self::utf8(substr($cell, 2)));
        }
        // Of a oneof the last member counts.
        $value = null;
        foreach (Wire::fields($cell) as [$tag, $type, $of]) {
            if ($tag <= 3 && $type !== ($tag === 3 ? 2 : 0)) {
                throw new UnexpectedValueException('Invalid cell');
            }
            $value = match ($tag) {
                1 => [$of !== 0 ? self::YES : self::NO, ''],
                2 => self::seen((string) (($of >> 1 & PHP_INT_MAX) ^ -($of & 1))),
                3 => self::seen(self::utf8($of)),
                default => $value,
            };
        }
        return $value;
    }

    /** @return array{int,string} */
    private static function seen(#[\SensitiveParameter] string $s): array
    {
        $form = self::form($s);
        return match ($form) {
            self::EMPTY => self::BLANK,
            self::OTHER => self::SOMETHING,
            default => [$form, $s],
        };
    }

    /** Never more than whether there is one, of a value that is $hidden. */
    private static function unless(array $value, bool $hidden): array
    {
        return $hidden && $value[0] !== self::EMPTY ? self::SOMETHING : $value;
    }

    /** Whether it can be the same as another one: what is only something is never known to be. */
    private static function same(array $a, array $b): bool
    {
        return $a[0] !== self::OTHER && $a === $b;
    }

    /** Its text, where that tells it from others. */
    private static function known(?array $value): ?string
    {
        return $value !== null && $value[0] >= self::WORD && $value[0] <= self::KEY ? $value[1] : null;
    }

    /** Whether it can name a record or a person. */
    private static function names(array $value): bool
    {
        return $value[0] === self::KEY || ($value[0] === self::NUMBER && $value[1] !== '0' && $value[1][0] !== '-');
    }

    /** Whether a record can be in such a state: a word, or a number from -9 to 9. */
    private static function state(array $value): bool
    {
        return $value[0] === self::WORD || ($value[0] === self::NUMBER && strlen(ltrim($value[1], '-')) === 1);
    }

    /** What a text is, by its form. */
    private static function form(#[\SensitiveParameter] string $s): int
    {
        $n = strlen($s);
        return match (true) {
            $n === 0 => self::EMPTY,
            $n > 64 => self::OTHER,
            $s === '0' || preg_match('/^-?[1-9][0-9]{0,17}$/D', $s) === 1 => self::NUMBER,
            $n >= 16 && preg_match('/^[0-9A-Za-z_-]++$/D', $s) === 1 && preg_match_all('/[0-9]/', $s) >= 3 => self::KEY,
            $n <= 32 && preg_match(self::WORDS, $s) === 1 => self::WORD,
            // A class, as polymorphic relations name one.
            preg_match('/^[A-Za-z_][0-9A-Za-z_]*+(?:\\\\[A-Za-z_][0-9A-Za-z_]*+)++$/D', $s) === 1 => self::WORD,
            default => self::OTHER,
        };
    }

    private static function named(#[\SensitiveParameter] string $s): bool
    {
        return $s !== '' && strlen($s) <= self::MAX_NAME && !preg_match('/[\x00-\x1f\x7f]|\xc2[\x80-\x9f]/', $s);
    }

    /** The name a column is compared by, in small letters and without dots; null for one that no schema has. */
    private static function name(#[\SensitiveParameter] string $s): ?string
    {
        return self::named($s) ? strtr($s, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ.', 'abcdefghijklmnopqrstuvwxyz_') : null;
    }

    /** Adds what $record does not say itself; whether there was no room for something. */
    private static function fill(array &$record, array $with): bool
    {
        $record += $with;
        if (count($record) <= self::MAX_COLUMNS) {
            return false;
        }
        $record = array_slice($record, 0, self::MAX_COLUMNS, true);
        return true;
    }

    /** {@see Otlp::secret()}, once for each name of a request. */
    private function sensitive(string $name): bool
    {
        return $this->sensitive[$name] ??= Otlp::secret($name);
    }

    /** Whether a rule redacts a column of a table. */
    private function redacted(string $table, string $column): bool
    {
        return $this->redaction->hides($table, $column);
    }

    /** Whether a rule redacts a column of one of the statement's tables. */
    private function anywhere(string $column): bool
    {
        foreach ($this->tables as $table => $_) {
            if ($this->redacted((string) $table, $column)) {
                return true;
            }
        }
        return false;
    }

    // Statements. Positions outside the tokens match nothing.

    /**
     * Takes an encoded statement as the one to read.
     *
     * @return bool false for one that is too long, has no end or a name that no schema has, or a text of several
     */
    private function statement(#[\SensitiveParameter] string $of): bool
    {
        [$text, $rows, $this->mysql, $this->count] = ['', '', false, 0];
        $this->bound = $this->names = $names = [];
        foreach (Wire::fields($of, PHP_INT_MAX) as [$tag, $type, $value]) {
            if ($tag <= 6 && $type !== ($tag === 2 || $tag === 5 ? 0 : 2)) {
                throw new UnexpectedValueException('Invalid statement');
            }
            match ($tag) {
                1 => $text = self::utf8($value),
                2 => $this->mysql = $value !== 0,
                3 => $this->bound[] = self::cell($value),
                4 => $names[] = ltrim(self::utf8($value), ':'),
                5 => $this->count = $value,
                6 => $rows .= $value,
                default => null,
            };
        }
        [$this->labels, $this->cells] = self::decoded($rows);
        if (strlen($text) > self::MAX_SQL || ($t = Sql::tokens($text, $this->mysql)) === null) {
            return false;
        }
        while ($t && end($t)[2] === ';') {
            array_pop($t);
        }
        $depth = 0;
        foreach ($t as [, , $is]) {
            $depth += (int) ($is === '(') - (int) ($is === ')');
            if ($is === ';' || $depth < 0 || $depth > self::MAX_NESTED) {
                return false;
            }
        }
        if ($depth !== 0) {
            return false;
        }
        $this->t = $t;
        // Those around the whole of it, or around the first of several queries.
        for ($n = 0; $n < self::MAX_NESTED && $this->op(0, '('); ++$n) {
            for ($depth = 1, $end = 1; $depth > 0; ++$end) {
                $depth += (int) $this->op($end, '(') - (int) $this->op($end, ')');
            }
            array_splice($this->t, $end - 1, 1);
            array_shift($this->t);
        }
        $exists = $this->op(0, 'SELECT') && $this->op(1, 'EXISTS') && $this->op(2, '(');
        if ($exists) {
            for ($depth = 1, $end = 3; $depth > 0; ++$end) {
                $depth += (int) $this->op($end, '(') - (int) $this->op($end, ')');
            }
            for ($k = $end; $exists && isset($this->t[$k]); ++$k) {
                $exists = $this->op($k, 'AS') || Sql::identifier($this->t[$k]) !== null || Sql::literal($this->t[$k]) !== null;
            }
            if ($exists) {
                $this->t = array_slice($this->t, 3, $end - 4);
            }
        }
        $this->did = self::DEEDS[$this->t[0][2] ?? ''] ?? 0;
        $this->tables = [];
        foreach (Sql::tables($this->t, $this->mysql) as $name) {
            if (($name = self::name($name)) === null) {
                return false;
            }
            $this->tables[$name] = true;
        }
        if (count($this->tables) > self::MAX_TABLES) {
            return false;
        }
        $this->asked = $this->closed = $open = [];
        $asked = 0;
        foreach ($this->t as $k => [$type, , $is]) {
            $this->asked[] = $asked;
            $asked += (int) ($is === '?');
            if ($is === '(') {
                $open[] = $k;
            } elseif ($is === ')') {
                $this->closed[array_pop($open)] = $k + 1;
            }
            if ($type !== Sql::OP && $is !== '' && $this->op($k - 1, '.')) {
                $this->t[$k][2] = ''; // behind a dot it is a name and none of these words
            }
        }
        foreach ($names as $n => $name) {
            if ($n < self::MAX_BOUND && $n < count($this->bound)) {
                $this->names[$name] = $n; // the last of a name counts
            }
        }
        $this->scope = $this->part() ?? self::scope(['', null], []);
        $this->main = $this->scope[0];
        $this->end = $this->did === self::CREATED ? $this->table(1, 'INTO')[1] ?? 0 : 0;
        if ($this->main[1] !== null) {
            $this->tables[self::name($this->main[1])] = true;
        }
        $this->several = false;
        $this->said = $this->items = [];
        $this->sorted = null;
        foreach ($this->t as $k => [, , $is]) {
            $this->several = $this->several || $is === 'UNION' || $is === 'EXCEPT' || $is === 'INTERSECT';
            $spelled = $this->called($k);
            // The name of a value that was sent is none of the schema.
            if ($spelled === null || (isset($this->names[$spelled]) && $this->op($k - 1, ':'))) {
                continue;
            }
            $plain = self::name($spelled);
            if ($plain === null) {
                return false;
            }
            $this->said[$plain] ??= null; // a rule is looked for when somebody asks
            if ($this->sensitive($spelled) || $this->sensitive($plain)) {
                $this->said[$plain] = true;
            }
        }
        if ($this->main[1] !== null && !$this->several && !$exists) {
            $this->items = $this->gives();
        }
        $answer = $exists ? null : $this->counts();
        $this->answer = $answer ?? ($exists ? self::WHETHER : self::RECORDS);
        $this->made = $answer === null && $this->did === self::READ && $this->sums(0, count($this->t));
        return true;
    }

    private function op(int $k, string $op): bool
    {
        return ($this->t[$k][2] ?? '') === $op;
    }

    private function word(int $k, string ...$words): bool
    {
        return in_array($this->t[$k][2] ?? '', $words, true);
    }

    /** The next `FROM` that ends what is selected: `a IS DISTINCT FROM b` compares. */
    private function from(int $from, int $to): ?int
    {
        while (($k = $this->outside($from, $to, ['FROM' => 1])) !== null && $this->word($k - 1, 'DISTINCT')) {
            $from = $k + 1;
        }
        return $k;
    }

    /** What it answers when all that it selects is how many there are, under any name. */
    private function counts(): ?int
    {
        $n = count($this->t);
        if (!$this->word(1, 'COUNT') || !$this->op(2, '(') || $this->outside(1, $n, ['GROUP' => 1]) !== null) {
            return null;
        }
        $of = $this->closed(2);
        $from = $this->from(1, $n);
        $end = $this->cast($of);
        if ($from === null || $end === null || $from > $end + (int) $this->word($end, 'AS') + 1) {
            return null;
        }
        return $of === 5 && ($this->op(3, '*') || Sql::literal($this->t[3]) !== null) ? self::WHETHER : self::SOME;
    }

    /** Whether the query $from..$to gives a row when it finds nothing too: all it selects is made of whatever it finds, some of it by a call. */
    private function sums(int $from, int $to): bool
    {
        $end = $this->from($from + 1, $to) ?? $to;
        for ($k = $from + 1; $k < $end && !($this->op($k + 1, '(') && Sql::identifier($this->t[$k]) !== null); ++$k);
        if ($k >= $end || $this->outside($end, $to, ['GROUP' => 1]) !== null) {
            return false;
        }
        foreach ($this->parts($from + 1, $end, self::COMMA) as [$a, $b]) {
            if ($this->item($a, $b)[0] !== self::EXPRESSION) {
                return false;
            }
        }
        return true;
    }

    /** The name at $k: behind a dot a reserved word is one too. */
    private function called(int $k): ?string
    {
        $token = $this->t[$k] ?? null;
        return Sql::identifier($token) ?? ($this->op($k - 1, '.') ? Sql::word($token) : null);
    }

    /** The same as the database compares it: PostgreSQL has small letters where it is not quoted. */
    private function folded(int $k): ?string
    {
        $name = $this->called($k);
        return $name === null || $this->mysql || Sql::word($this->t[$k]) === null ? $name : strtolower($name);
    }

    /**
     * The first token of $from..$to outside parentheses and brackets that is one of $of.
     *
     * @param array<string,int> $of words and operators as keys
     */
    private function outside(int $from, int $to, array $of): ?int
    {
        $t = $this->t;
        for ($depth = 0, $k = $from; $k < $to; ++$k) {
            $is = $t[$k][2];
            if ($is === '(' || $is === '[') {
                ++$depth;
            } elseif ($is === ')' || $is === ']') {
                --$depth;
            } elseif ($depth === 0 && isset($of[$is])) {
                return $k;
            }
        }
        return null;
    }

    /** $from..$to cut at the tokens outside parentheses that are one of $at. @return list<array{int,int}> */
    private function parts(int $from, int $to, array $at): array
    {
        for ($parts = []; ($k = $this->outside($from, $to, $at)) !== null; $from = $k + 1) {
            $parts[] = [$from, $k];
        }
        $parts[] = [$from, $to];
        return $parts;
    }

    /** Behind the parenthesis that closes the one at $k, or else behind the token there. */
    private function closed(int $k): ?int
    {
        return isset($this->t[$k]) ? $this->closed[$k] ?? $k + 1 : null;
    }

    /**
     * Where a condition or a list of tables that begins at $from ends. `FOR JOIN` and `FOR SYSTEM_TIME` go on with a table.
     *
     * @param array<string,int> $ends {@see self::ENDS} or {@see self::ENDS_TABLES}
     */
    private function ends(int $from, array $ends, ?int $to = null): int
    {
        $to ??= count($this->t);
        while (($k = $this->outside($from, $to, $ends)) !== null && $this->word($k, 'FOR') && !$this->word($k + 1, 'UPDATE', 'SHARE', 'NO', 'KEY')) {
            $from = $k + 1;
        }
        return $k ?? $to;
    }

    /** Whether one of $words is among the tokens $from..$to. @param array<string,int> $words */
    private function among(int $from, int $to, array $words): bool
    {
        for ($k = $from; $k < $to; ++$k) {
            if (isset($words[$this->t[$k][2]])) {
                return true;
            }
        }
        return false;
    }

    /** The table named at $k, and where it ends. @return ?array{array{string,?string},int} */
    private function table(int $k, string $skip = ''): ?array
    {
        [$kind, $read] = Sql::table($this->t, $k, $this->mysql, $skip) ?? [null, 0];
        if ($kind === null) {
            return null;
        }
        for ($at = $read - 1; $this->called($at) !== $kind; --$at) {
            if ($at === $k) {
                return null;
            }
        }
        // `ONLY (users)`, and SQL Server's `[users]`
        $end = $at + 1 + (int) $this->op($at + 1, ']');
        for ($i = $k; $i < $at; ++$i) {
            $end += (int) $this->op($i, '(');
        }
        $called = $this->folded($at);
        $call = $this->did !== self::CREATED && $this->op($end, '(');
        if ($call && ($end = $this->closed($end)) === null) {
            return null;
        }
        $alias = $end + (int) $this->word($end, 'AS');
        if (!$this->word($alias, 'SET', 'VALUES', 'VALUE', 'OVERRIDING', 'PARTITION') && ($name = $this->folded($alias)) !== null) {
            $called = $name;
            $end = $alias + 1;
        }
        $made = $call || ($this->did !== self::CREATED && $end > $alias && $this->op($end, '('));
        return [[$called, !$made && self::named($kind) ? strtr($kind, '.', '_') : null], $end];
    }

    /**
     * The tables of a list of them, also within parentheses.
     *
     * @param list<array{string,?string}> $found
     */
    private function sources(int $from, int $to, array &$found): void
    {
        for ($next = $from; $next !== null;) {
            $k = $next + (int) $this->word($next, 'LATERAL');
            $end = $this->op($k, '(') ? $this->closed($k) : null;
            if ($end === null) {
                $table = $this->table($k);
                if ($table !== null) {
                    $found[] = $table[0];
                }
            } elseif ($this->among($k, $end, self::QUERY)) {
                $found[] = [$this->folded($end + (int) $this->word($end, 'AS')) ?? '', null];
            } else {
                $this->sources($k + 1, $end - 1, $found);
            }
            for ($next = $k; ($next = $this->outside($next, $to, self::ANOTHER)) !== null;) {
                // `JOIN b USING (id)` names columns, and `DELETE FROM a USING (SELECT …) b` a table.
                $using = $this->word($next++, 'USING') && $this->op($next, '(') ? $this->closed($next) : null;
                if ($using === null || $this->among($next, $using, self::QUERY + ['JOIN' => 1])) {
                    break;
                }
            }
        }
    }

    /** What a column from there is called here: one of another table than the main one as when it comes back (`Of::called`). */
    private static function calledOf(int|string $of, string $column): ?string
    {
        return is_string($of) ? self::name("{$of}_$column") : ($of === self::MADE ? null : $column);
    }

    /**
     * The tables that a column can be of where it stands (`Scope`): the main one and those beside it, or of a query within a condition
     * its own and those $around it.
     *
     * @param ?array{string,?string} $main
     * @param array<array{string,?string}> $all
     * @return array{?array{string,?string},array<?string>,int|string,?array} the main one, the kinds of the others by what they are called,
     *     of two the first, where a column is from that is named without its table (`any`), and those around it
     */
    private static function scope(?array $main, array $all, ?array $around = null): array
    {
        $others = [];
        $any = $main !== null && !$all ? self::MAIN : self::ANY;
        foreach ($all as [$called, $kind]) {
            $others += [$called => $kind];
            $any = $kind === null ? self::MADE : $any;
        }
        return [$main, $others, $main === null && count($all) === 1 ? $kind ?? self::MADE : $any, $around];
    }

    /** The main table and those that take part beside it, as {@see self::scope()} has them. */
    private function part(): ?array
    {
        $n = count($this->t);
        $all = [];
        $at = 0;
        if ($this->did === self::CREATED) {
            $all[] = $this->table(1, 'INTO')[0] ?? null;
        } elseif ($this->did === self::CHANGED) {
            $set = $this->outside(1, $n, ['SET' => 1]);
            if ($set === null) {
                return null;
            }
            $this->sources(1, $set, $all);
            // PostgreSQL has the others behind what is set.
            $from = $this->from($set, $this->ends($set, self::ENDS_TABLES));
            if ($from !== null) {
                $this->sources($from + 1, $this->ends($from + 1, self::ENDS_TABLES), $all);
            }
        } elseif ($this->did !== 0) {
            $from = $this->from(1, $n);
            if ($from === null) {
                return null;
            }
            $this->sources(++$from, $this->ends($from, self::ENDS_TABLES), $all);
            // `DELETE c FROM posts p JOIN comments c`, and `DELETE c.* FROM …`
            if ($this->did === self::DELETED && $from > 2) {
                $of = $this->folded($from - ($from > 4 && $this->op($from - 2, '*') ? 4 : 2));
                $at = $of === null ? false : array_search($of, array_column($all, 0), true);
            }
        }
        if ($at === false || !isset($all[$at])) {
            return null;
        }
        $main = $all[$at];
        unset($all[$at]);
        return self::scope($main, $all);
    }

    /** Where a column is from by what its table is called at $k. */
    private function by(int $k, array $scope): int|string
    {
        $called = $this->folded($k);
        for ($of = $called === null ? null : $scope; $of !== null; $of = $of[3]) {
            if ($of[0] !== null && $of[0][0] === $called) {
                return self::MAIN;
            }
            if (array_key_exists($called, $of[1])) {
                return $of[1][$called] ?? self::MADE;
            }
        }
        return self::MADE;
    }

    /**
     * The column named at $k, a qualified name's last part, where it ends, and where it is from.
     *
     * @return ?array{string,int,int|string}
     */
    private function column(int $k, array $scope): ?array
    {
        if ($this->called($k) === null) {
            return null;
        }
        $first = $k;
        while ($this->op($k + 1, '.') && $this->called($k + 2) !== null) {
            $k += 2;
        }
        $name = self::name($this->called($k));
        return $name === null ? null : [$name, $k + 1, $k === $first ? $scope[2] : $this->by($k - 2, $scope)];
    }

    /** @return ?array{int,string} the value sent at place $i */
    private function bound(int $i): ?array
    {
        return $i < self::MAX_BOUND && array_key_exists($i, $this->bound) ? $this->bound[$i] : self::SOMETHING;
    }

    /**
     * The value written at $k or sent for the placeholder there, null for NULL, and where it ends, its cast included.
     *
     * @return ?array{?array{int,string},int}
     */
    private function value(int $k, int $depth = 0): ?array
    {
        $token = $this->t[$k] ?? null;
        if ($token === null) {
            return null;
        }
        $is = $token[2];
        $end = $k + 1;
        if (($literal = Sql::literal($token)) !== null) {
            $value = self::seen($literal);
        } elseif ($is === '-') {
            $literal = Sql::literal($this->t[$end++] ?? null);
            if ($literal === null) {
                return null;
            }
            $value = self::seen("-$literal");
        } elseif ($is === '?') {
            $value = $this->bound($this->asked[$k]);
        } elseif ($is === ':') {
            $name = Sql::word($this->t[$end++] ?? null);
            if ($name === null) {
                return null;
            }
            $value = isset($this->names[$name]) ? $this->bound($this->names[$name]) : self::SOMETHING;
        } elseif ($token[0] === Sql::OP && $is[0] === '$' && $is !== '$') {
            // Rust reads no number with an underscore, nor one that is no usize.
            $value = preg_match('/^\$0*+([1-9][0-9]{0,17})$/D', $is, $m) ? $this->bound((int) $m[1] - 1) : self::SOMETHING;
        } elseif ($is === 'NULL') {
            $value = null;
        } elseif ($is === 'TRUE' || $is === 'FALSE') {
            $value = [$is === 'TRUE' ? self::YES : self::NO, ''];
        } elseif ($depth < self::MAX_DEPTH && ($is === '(' || (($is === 'CAST' || $is === 'CONVERT') && $this->op($k + 1, '(')))) {
            // `(value)`, `CAST(value AS type)`, `CONVERT(value, type)`
            $open = $k + (int) ($is !== '(');
            $end = $this->closed($open);
            $inner = $end === null ? null : $this->value($open + 1, $depth + 1);
            if ($inner === null) {
                return null;
            }
            [$value, $at] = $inner;
            if (!($open === $k ? $at + 1 === $end : $this->word($at, 'AS', 'USING', ','))) {
                return null;
            }
        } else {
            return null;
        }
        $end = $this->cast($end);
        return $end === null ? null : [$value, $end];
    }

    /** Where the casts end that begin at $k: `::numeric(10, 2)[]`, `::timestamp with time zone`. */
    private function cast(int $k): ?int
    {
        while ($this->op($k, '::')) {
            $k += 2;
            while ($this->op($k, '.')) {
                $k += 2;
            }
            $k += (int) $this->word($k, 'PRECISION', 'VARYING');
            if ($this->op($k, '(') && ($k = $this->closed($k)) === null) {
                return null;
            }
            if ($this->word($k, 'WITH', 'WITHOUT') && $this->word($k + 1, 'TIME')) {
                $k += 3;
            }
            while ($this->op($k, '[')) {
                $k += Sql::literal($this->t[$k + 1] ?? null) === null ? 1 : 2;
                if (!$this->op($k++, ']')) {
                    return null;
                }
            }
        }
        return $k;
    }

    /**
     * What the records hold that the condition $from..$to selects, or those of other tables they were found with: comparisons with a
     * value that `AND` joins, also within parentheses and in a query that has to find something. Of alternatives nothing is certain,
     * nor of a column that can be of several tables.
     *
     * @param array{compared:list<array{string,list<array{int,string}>,int|string}>,whole:bool,rest:?list<array>} $out (`Holds`) each
     *     comparison of a column with one of these values for itself, and where that is from; whether these are all of the condition; and
     *     when that was asked the rest of it, null when that leaves out records in another way
     */
    private function conditions(int $from, int $to, int $depth, array $scope, array &$out): void
    {
        $other = ['OR' => 1, 'XOR' => 1, 'CASE' => 1] + ($this->mysql ? ['||' => 1] : []);
        if ($depth === self::MAX_DEPTH || $this->outside($from, $to, $other) !== null) {
            $this->rest($from, $to, $scope, $out);
            return;
        }
        // PostgreSQL joins texts and compares lists with `||` and `&&`.
        $parts = $this->parts($from, $to, ['AND' => 1] + ($this->mysql ? ['&&' => 1] : []));
        for ($i = 0; isset($parts[$i]); ++$i) {
            [$a, $b] = $parts[$i];
            // The `AND` of `at BETWEEN 1 AND 2` joins no conditions.
            if (isset($parts[$i + 1]) && $this->outside($a, $b, ['BETWEEN' => 1]) !== null) {
                $b = $parts[++$i][1];
            }
            if ($this->op($a, '(') && $this->closed($a) === $b) {
                $this->conditions($a + 1, $b - 1, $depth + 1, $scope, $out);
            } elseif (($query = $this->finds($a, $b, $scope)) !== null) {
                $out['whole'] = false;
                $this->within($query[0], $b - 1, $query[1], $depth + 1, $scope, $out);
            } elseif (count($out['compared']) <= self::MAX_COLUMNS && ($compared = $this->compared($a, $b, $scope)) !== null) {
                $out['compared'][] = $compared;
            } else {
                $this->rest($a, $b, $scope, $out);
            }
        }
    }

    /** Reads $a..$b, a part of a condition that is no comparison with a value. */
    private function rest(int $a, int $b, array $scope, array &$out): void
    {
        $out['whole'] = false;
        if ($out['rest'] === null) {
            return;
        }
        // `1 = 1`
        $one = $this->value($a);
        if ($one !== null && $one[0] !== null && $this->op($one[1], '=')) {
            $other = $this->value($one[1] + 1);
            if ($other !== null && $other[1] === $b && $other[0] !== null && self::same($other[0], $one[0])) {
                return;
            }
        }
        self::asks($this->asksOf($a, $b, $scope), $out);
    }

    /** What $a..$b asks (`asks` within `rest`), null when it cannot be read. @return ?array{0:int,1:string,2?:int|string,3?:int|string} */
    private function asksOf(int $a, int $b, array $scope): ?array
    {
        $one = $this->column($a, $scope);
        if ($one === null) {
            return null;
        }
        [$column, $k, $of] = $one;
        if ($this->op($k, '=')) {
            $other = $this->column($k + 1, $scope);
            return $other !== null && $other[1] === $b ? self::together($column, $of, $other[0], $other[2]) : null;
        }
        if ($k + 3 === $b && $this->word($k, 'IS') && $this->word($k + 1, 'NOT') && $this->word($k + 2, 'NULL')) {
            $is = self::FILLED;
        } else {
            $k = $this->cast($k);
            // What a list is sorted by is compared to go on behind the last page.
            if ($k === null || !$this->word($k, '>=', '>') || !$this->time($k + 1, $b) || $this->sorts($column)) {
                return null;
            }
            $is = self::SINCE;
        }
        $column = self::calledOf($of, $column);
        return $column === null ? null : [$is, $column];
    }

    /** Adds what a part asks (`Holds::asks`). */
    private static function asks(?array $rest, array &$out): void
    {
        if ($rest === null) {
            $out['rest'] = null;
        } elseif ($out['rest'] !== null) {
            $out['rest'][] = $rest;
        }
    }

    /** That a column of one table is one of another: by it a record names one of another table. */
    private static function together(string $one, int|string $of, string $other, int|string $to): ?array
    {
        if ($one === 'id') {
            [$one, $of, $other, $to] = [$other, $to, $one, $of];
        }
        $column = $one !== 'id' && $other === 'id' && $of !== $to && $to !== self::MADE ? self::calledOf($of, $one) : null;
        return $column === null ? null : [self::LINKS, $column, $of, $to];
    }

    /** Whether $from..$to is a time: a text that is no word or number, or now, and some time before or after that. */
    private function time(int $from, int $to): bool
    {
        $value = $this->value($from);
        if ($value !== null && $value[1] === $to) {
            return $value[0] !== null && $value[0][0] === self::OTHER;
        }
        $call = $this->op($from + 1, '(');
        if (!$this->word($from, 'CURRENT_DATE', 'CURRENT_TIMESTAMP', 'LOCALTIMESTAMP') && !($this->word($from, 'NOW') && $call && $this->op($from + 2, ')'))) {
            return false;
        }
        $k = $this->cast($call ? $this->closed($from + 1) : $from + 1);
        if ($k === null) {
            return false;
        }
        for (; $k < $to; ++$k) {
            if (!$this->word($k, '-', '+', 'INTERVAL', 'DAY', 'HOUR', 'MINUTE', 'MONTH', 'WEEK', 'YEAR') && Sql::literal($this->t[$k]) === null) {
                return false;
            }
        }
        return true;
    }

    /** Whether what comes back is sorted by $column. */
    private function sorts(string $column): bool
    {
        if ($this->sorted === null) {
            $this->sorted = [];
            $n = count($this->t);
            for ($k = ($this->outside(1, $n, ['ORDER' => 1]) ?? $n) + 2; $k < $n; ++$k) {
                $called = $this->called($k);
                if ($called !== null && ($name = self::name($called)) !== null) {
                    $this->sorted[$name] = true;
                }
            }
        }
        return isset($this->sorted[$column]);
    }

    /** Whether a value can end with the token at $k. */
    private function endsValue(int $k): bool
    {
        $token = $this->t[$k];
        return $this->word($k, ')', ']', '?', 'END', 'NULL', 'TRUE', 'FALSE') || Sql::literal($token) !== null || Sql::identifier($token) !== null;
    }

    /**
     * Where the query begins that has to find something for $a..$b to hold: `EXISTS (SELECT …)`, `id IN (SELECT …)`, `id = ANY (SELECT …)`;
     * and the column that it has to find.
     *
     * @return ?array{int,?array{string,int,int|string}} the latter as {@see self::column()} has it
     */
    private function finds(int $a, int $b, array $scope): ?array
    {
        if (!$this->op($b - 1, ')')) {
            return null; // as most end
        }
        $column = null;
        if ($this->word($a, 'EXISTS')) {
            $open = $a + 1;
        } else {
            $column = $this->column($a, $scope);
            $k = $column[1] ?? $b;
            $open = $k + ($this->word($k, 'IN') ? 1 : 2);
            if ($open === $k + 2 && !($this->op($k, '=') && $this->word($k + 1, 'ANY', 'SOME'))) {
                return null;
            }
        }
        return $this->op($open, '(') && $this->closed($open) === $b && $this->word($open + 1, 'SELECT')
            && !$this->sums($open + 1, $b - 1) ? [$open + 1, $column] : null;
    }

    /**
     * What holds of the records that the query $from..$to finds, by their tables.
     *
     * @param ?array{string,int,int|string} $of the column that has to be the one it selects
     */
    private function within(int $from, int $to, ?array $of, int $depth, array $around, array &$out): void
    {
        $start = $this->from($from + 1, $to);
        if ($start === null) {
            $out['rest'] = null;
            return;
        }
        $end = $this->ends($start + 1, self::ENDS_TABLES, $to);
        $others = [];
        $this->sources($start + 1, $end, $others);
        $scope = self::scope(null, $others, $around);
        if ($out['rest'] !== null) {
            // The first few of what it finds need not have that column.
            if ($this->outside($end, $to, ['HAVING' => 1, 'OFFSET' => 1] + ($of === null ? [] : ['LIMIT' => 1, 'FETCH' => 1])) !== null) {
                $out['rest'] = null;
            }
            if ($of !== null) {
                $column = $this->column($from + 1, $scope);
                self::asks($column !== null && $column[1] === $start ? self::together($of[0], $of[2], $column[0], $column[2]) : null, $out);
            }
        }
        $this->joined($start + 1, $end, $depth, $scope, $out);
        if ($end < $to && $this->word($end, 'WHERE')) {
            $this->conditions($end + 1, $this->ends($end + 1, self::ENDS, $to), $depth, $scope, $out);
        }
    }

    /** What holds of the tables that the list $from..$to joins. One that may be missing says nothing. */
    private function joined(int $from, int $to, int $depth, array $scope, array &$out): void
    {
        if ($this->outside($from, $to, ['RIGHT' => 1, 'FULL' => 1]) !== null) {
            $out['rest'] = null;
            return;
        }
        $next = $this->outside($from, $to, self::JOIN);
        $after = $from;
        while (($k = $next) !== null) {
            // What is joined within parentheses is not read.
            if ($out['rest'] !== null && $this->among($after, $k, self::JOIN)) {
                $out['rest'] = null;
            }
            $after = $k + 1;
            $next = $this->outside($k + 1, $to, self::JOIN);
            $end = $this->outside($k + 1, $next ?? $to, self::JOINED) ?? $next ?? $to;
            if ($this->word($k - 1, 'LEFT', 'OUTER')) {
                // `a LEFT JOIN b JOIN c ON … ON …`: what comes next can be missing too.
                if ($this->outside($k + 1, $end, ['ON' => 1, 'USING' => 1]) === null) {
                    $out['rest'] = null;
                    return;
                }
                continue;
            }
            $on = $this->outside($k + 1, $end, ['ON' => 1]);
            if ($on !== null) {
                $this->conditions($on + 1, $end, $depth, $scope, $out);
            } elseif (!$this->word($k - 1, 'CROSS')) {
                $out['rest'] = null; // each of these is a column of two tables
            }
        }
        if ($out['rest'] !== null && $this->among($after, $to, self::JOIN)) {
            $out['rest'] = null;
        }
    }

    /** The value that fills $from..$to, null for NULL; false for anything else. @return array{int,string}|false|null */
    private function whole(int $from, int $to): array|false|null
    {
        $value = $this->value($from);
        return $value !== null && $value[1] === $to ? $value[0] : false;
    }

    /** @return ?array{string,list<array{int,string}>,int|string} a column with one of these values, and where it is from (`Compared`) */
    private function compared(int $a, int $b, array $scope): ?array
    {
        [$own, $k, $of] = $this->column($a, $scope) ?? ['', $b, self::MADE];
        // Of another table it is under the name that it has when it comes back. A rule can be for its own.
        $column = $of === self::ANY ? null : self::calledOf($of, $own);
        if ($column === null || $k >= $b) {
            return null;
        }
        if ($this->op($k, '=')) {
            $values = [$this->whole($k + 1, $b)];
        } elseif ($this->op($k, '<=>')) {
            $values = [$this->whole($k + 1, $b) ?? self::NOTHING];
        } elseif ($this->word($k, 'IS') && $this->word($k + 1, 'NULL') && $k + 2 === $b) {
            $values = [self::NOTHING];
        } elseif ($this->word($k, 'IN') && $this->op($k + 1, '(') && $this->closed($k + 1) === $b) {
            $values = [];
            foreach ($this->parts($k + 2, $b - 1, self::COMMA) as [$from, $to]) {
                $values[] = $value = $this->whole($from, $to);
                if ($value === false) {
                    break;
                }
            }
        } else {
            return null;
        }
        if (in_array(false, $values, true)) {
            return null;
        }
        // Nothing equals NULL.
        $values = array_values(array_filter($values));
        if ($values && ($this->hides($own) || $this->hides($column))) {
            foreach ($values as $i => $value) {
                $values[$i] = self::unless($value, true);
            }
        }
        return $values ? [$column, $values, $of] : null;
    }

    /** What an expression sets a column to; null when it may leave it as it is. @return ?array{int,string} */
    private function expression(int $from, int $to): ?array
    {
        $value = $this->whole($from, $to);
        if ($value !== false) {
            return $value ?? self::NOTHING;
        }
        if ($this->word($from, 'COALESCE', 'IFNULL') && $this->op($from + 1, '(') && $this->closed($from + 1) === $to) {
            $value = $this->value($from + 2);
            if ($value !== null && $this->op($value[1], ',')) {
                return $value[0];
            }
        }
        return self::SOMETHING;
    }

    /** What `SET` assigns to columns of the main table. @return list<array{string,array{int,string}}> */
    private function assigned(int $from, int $to): array
    {
        $out = [];
        foreach ($this->parts($from, $to, self::COMMA) as [$a, $b]) {
            [$column, $k, $of] = $this->column($a, $this->scope) ?? ['', -1, self::MADE];
            // One without its table is the main one's, where a statement changes one only.
            if ($this->op($k, '=') && ($of === self::MAIN || !$this->op($a + 1, '.')) && ($value = $this->expression($k + 1, $b)) !== null) {
                $out[] = [$column, $value];
            }
        }
        return $out;
    }

    /** The first records that an `INSERT` lists, and how many it does. @return array{list<list<array{string,array}>>,int} */
    private function created(): array
    {
        $k = $this->end;
        $n = count($this->t);
        $set = $this->outside($k, $n, ['SET' => 1, 'VALUES' => 1, 'VALUE' => 1, 'SELECT' => 1, 'ON' => 1]);
        if ($set !== null && $this->word($set, 'SET')) {
            return [[$this->assigned($set + 1, $this->outside($set + 1, $n, ['ON' => 1, 'RETURNING' => 1, 'AS' => 1]) ?? $n)], 1];
        }
        $end = $this->op($k, '(') ? $this->closed($k) : null;
        if ($end === null) {
            return [[], 0];
        }
        $columns = [];
        foreach ($this->parts($k + 1, $end - 1, self::COMMA) as [$a, $b]) {
            $name = $a + 1 === $b ? $this->called($a) : null;
            $columns[] = $name === null ? null : self::name($name);
        }
        $values = $this->outside($end, $n, ['VALUES' => 1, 'VALUE' => 1, 'SELECT' => 1]);
        if ($values === null || $this->word($values, 'SELECT')) {
            return [[], 0];
        }
        $out = [];
        $listed = 0;
        for ($k = $values + 1; $this->op($k, '(') && ($end = $this->closed($k)) !== null; $k = $end + (int) $this->op($end, ',')) {
            if (++$listed > self::MAX_RECORDS) {
                continue;
            }
            $given = [];
            foreach ($this->parts($k + 1, $end - 1, self::COMMA) as $i => [$a, $b]) {
                // `DEFAULT` gives nothing.
                if (isset($columns[$i]) && !($this->word($a, 'DEFAULT') && $a + 1 === $b)) {
                    $given[] = [$columns[$i], $this->expression($a, $b) ?? self::SOMETHING];
                }
            }
            $out[] = $given;
        }
        return [$out, $listed];
    }

    /**
     * The statement as deeds. $rest: also what else its condition asks than comparisons with a value.
     *
     * @return array{array{compared:list<array>,whole:bool,rest:?list<array>},list<array>,int,bool} what its condition says, as
     *     {@see self::conditions()} has it; per record it creates, or for all it changes, what it gives; how many records it lists to be
     *     created; and whether more was in it than is kept
     */
    private function read(bool $rest): array
    {
        $end = count($this->t);
        $holds = ['compared' => [], 'whole' => true, 'rest' => $rest && !$this->leaves() ? [] : null];
        $gives = [];
        $listed = 0;
        $more = false;
        if ($this->did === self::CREATED) {
            [$gives, $listed] = $this->created();
            $more = $listed > self::MAX_RECORDS;
        } else {
            $k = $this->several ? null : $this->outside(1, $end, ['WHERE' => 1]);
            if ($k !== null) {
                $this->conditions($k + 1, $this->ends($k + 1, self::ENDS), 0, $this->scope, $holds);
            }
            $whole = $k !== null && $holds['whole'];
            if ($this->scope[1] && !$this->several) {
                $this->joined(1, $k ?? $end, 0, $this->scope, $holds);
            }
            $holds['whole'] = $whole;
            if ($this->did === self::CHANGED && ($k = $this->outside(1, $end, ['SET' => 1])) !== null) {
                $gives[] = $this->assigned($k + 1, $this->outside($k + 1, $end,
                    ['WHERE' => 1, 'FROM' => 1, 'RETURNING' => 1, 'ORDER' => 1, 'LIMIT' => 1]) ?? $end);
            }
        }
        if (count($holds['compared']) > self::MAX_COLUMNS) {
            $more = true;
            $holds['whole'] = false;
            $holds['rest'] = null;
            array_pop($holds['compared']);
        }
        $given = [];
        foreach ($gives as $pairs) {
            $more = $more || count($pairs) > self::MAX_COLUMNS;
            $record = [];
            foreach (array_slice($pairs, 0, self::MAX_COLUMNS) as [$column, $value]) {
                $record[$column] ??= self::unless($value, $this->hides($column));
            }
            $given[] = $record;
        }
        return [$holds, $given, $listed, $more];
    }

    /**
     * Whether it can give nothing though its condition finds something: it is about a later page or about groups, asks for none, or leaves
     * out what somebody else works on.
     */
    private function leaves(): bool
    {
        $n = count($this->t);
        $of = ['HAVING' => 1, 'OFFSET' => 1, 'LIMIT' => 1, 'FETCH' => 1, 'SKIP' => 1];
        for ($k = 0; ($k = $this->outside($k + 1, $n, $of)) !== null;) {
            $is = $this->t[$k][2];
            $value = $this->value($k + ($is === 'FETCH' ? 2 : 1));
            $zero = $value !== null && $value[0] === [self::NUMBER, '0'];
            if (match ($is) {
                'HAVING' => true,
                'OFFSET' => !$zero,
                'LIMIT' => $value !== null && $zero !== $this->op($value[1], ','), // MySQL's `LIMIT 20, 10`
                'FETCH' => $zero,
                'SKIP' => $this->word($k + 1, 'LOCKED'),
            }) {
                return true;
            }
        }
        return false;
    }

    /** Whether no more is told of $column than that it holds something: its name is secret, or a rule redacts it in one of the tables. */
    private function hides(string $column): bool
    {
        if (!array_key_exists($column, $this->said)) {
            return $this->sensitive($column) || $this->anywhere($column);
        }
        return $this->said[$column] ??= $this->anywhere($column);
    }

    /** What it selects, or a change returns. @return list<array> */
    private function gives(): array
    {
        $n = count($this->t);
        if ($this->did === self::READ) {
            $from = 1;
            $to = $this->from(1, $n) ?? $n;
            $to = $this->outside(1, $to, ['INTO' => 1]) ?? $to;
            while ($from < $to) {
                if ($this->word($from, 'DISTINCT')) {
                    if ($this->word(++$from, 'ON')) {
                        $from = $this->closed($from + 1) ?? $from;
                    }
                } elseif ($this->word($from, ...self::HOW)) {
                    ++$from;
                } else {
                    break;
                }
            }
        } else {
            $from = $this->outside(1, $n, ['RETURNING' => 1]);
            if ($from === null) {
                return [];
            }
            ++$from;
            $to = $n;
        }
        return array_map(fn(array $part): array => $this->item(...$part), $this->parts($from, $to, self::COMMA));
    }

    private function item(int $a, int $b): array
    {
        if ($b > $a && $this->op($b - 1, '*') && ($b - $a === 1 || ($b - $a > 2 && $this->op($b - 2, '.')))) {
            return [self::ALL, $b - $a === 1 ? $this->scope[2] : $this->by($b - 3, $this->scope)];
        }
        $named = $b > $a + 2 && $this->word($b - 2, 'AS');
        // MySQL's `BINARY name` and PostgreSQL's `name ISNULL` have no name of their own.
        $bare = $b > $a + 1 && Sql::identifier($this->t[$b - 1]) !== null && !$this->word($b - 1, 'ISNULL', 'NOTNULL') && !$this->word($b - 2, 'BINARY');
        if ($this->word($a, 'CAST') && $this->op($a + 1, '(')) {
            [$column, $k, $of] = $this->column($a + 2, $this->scope) ?? ['', null, 0];
            $k = $k !== null && $this->word($k, 'AS') ? $this->closed($a + 1) : null;
        } else {
            [$column, $k, $of] = $this->column($a, $this->scope) ?? ['', null, 0];
        }
        $k = $k === null ? null : $this->cast($k);
        if ($k !== null) {
            $back = $k === $b ? $column : (($named && $k + 2 === $b) || ($bare && $k + 1 === $b) ? $this->label($b - 1) : null);
            if ($back !== null) {
                return [self::COLUMN, $back, $column, $of];
            }
        }
        // `count(*) total`: what stands before a name ends a value, and is no type that something is cast to.
        return [self::EXPRESSION, $named || ($bare && $this->endsValue($b - 2) && !$this->casts($a, $b)) ? $this->label($b - 1) : null];
    }

    /** The name given at $k, as it comes back: PostgreSQL cuts it. */
    private function label(int $k): ?string
    {
        $token = $this->t[$k];
        $text = Sql::word($token) ?? Sql::identifier($token) ?? Sql::literal($token);
        return $text === null ? null : self::name($this->mysql ? $text : mb_strcut($text, 0, self::MAX_LABEL, 'UTF-8'));
    }

    /** Whether $a..$b ends with a cast. */
    private function casts(int $a, int $b): bool
    {
        for ($k = $b - 1; $k >= $a && !$this->op($k, '::'); --$k);
        return $k >= $a && $this->cast($k) === $b;
    }

    /**
     * Of each name under which something came back the column that it is, null for what is no column for certain. By its place in the
     * list, where the names fit; else a row has one of two columns with one name, the last.
     *
     * @return list<?array{string,bool,bool}> what it is called, whether it is hidden, and whether that is another name than its own
     */
    private function back(): array
    {
        $items = $this->items;
        $n = count($this->labels);
        $m = count($items);
        $names = array_map(self::name(...), $this->labels);
        for ($first = 0; $first < $m && $items[$first][0] !== self::ALL; ++$first);
        for ($last = 0; $first < $m && $items[$m - 1 - $last][0] !== self::ALL; ++$last);
        $placed = $first < $m ? $n >= $first + $last : $n === $first;
        for ($i = 0; $placed && $i < $first + $last; ++$i) {
            // Those before the first `*`, then those behind the last.
            [$item, $name] = $i < $first ? [$items[$i], $names[$i]] : [$items[$m - 1 - $i + $first], $names[$n - 1 - $i + $first]];
            $placed = $item[1] === null || $item[1] === $name;
        }
        // Of the columns of several tables those of the main one come first.
        $star = null;
        $stars = $made = 0;
        // The last that has a name, and the last that can have any.
        $byName = [];
        $any = null;
        for ($i = $placed ? $first : 0, $to = $placed ? $m - $last : $m; $i < $to; ++$i) {
            [$is, $of] = $items[$i];
            if ($is === self::ALL) {
                $star ??= $of;
                ++$stars;
                $made += (int) ($of === self::MADE);
            }
            if ($is === self::ALL || $of === null) {
                $any = $i;
            } else {
                $byName[$of] = $i;
            }
        }
        if ($stars !== 1) {
            $star = $made === 0 && ($star === self::MAIN || $star === self::ANY) ? self::ANY : self::MADE;
        }
        $met = $out = [];
        foreach ($this->labels as $at => $label) {
            $name = $names[$at];
            if ($placed && $at < $first) {
                $i = $at;
            } elseif ($placed && $at >= $n - $last) {
                $i = $m - $n + $at;
            } else {
                $i = $name !== null && isset($byName[$name]) ? max($byName[$name], $any ?? 0) : $any;
            }
            $out[] = null;
            if ($i === null || $name === null || $items[$i][0] === self::EXPRESSION) {
                continue;
            }
            if ($items[$i][0] === self::COLUMN) {
                $out[$at] = $this->columnBack($label, $name, $items[$i][2], $items[$i][3]);
            } elseif (preg_match('/^[0-9A-Za-z_$ \x80-\xff-]*+$/D', $label)) {
                // An expression can come back under its text, which can hold a value.
                $again = $star === self::ANY && isset($met[$name]);
                $met[$name] = true;
                $out[$at] = $again ? null : $this->columnBack($label, $name, $name, $star);
            }
        }
        return $out;
    }

    /** @return ?array{string,bool,bool} */
    private function columnBack(string $label, string $name, string $column, int|string $of): ?array
    {
        $called = self::calledOf($of, $column);
        return $called === null ? null : [$called, $this->hides($column) || $this->hides($name) || $this->hides($called) || $this->sensitive($label),
            $name !== $column];
    }

    /**
     * The names of what came back that the statement gave to a hidden column, or can have given to one: those of what is no column for
     * certain, where it names a hidden one.
     *
     * @param list<?array{string,bool,bool}> $back {@see self::back()}
     * @return array<true>
     */
    private function masks(array $back): array
    {
        $any = null;
        $out = [];
        foreach ($this->labels as $at => $label) {
            $name = self::name($label);
            if ($name !== null && ($back[$at] === null ? $any ??= $this->namesHidden() : $back[$at][1] && $back[$at][2])) {
                $out[$name] = true;
            }
        }
        return $out;
    }

    /** Whether the statement names a hidden column. */
    private function namesHidden(): bool
    {
        if (count($this->said) * count($this->tables) > self::MAX_NAMED) {
            return true;
        }
        foreach ($this->said as $name => $_) {
            if ($this->hides((string) $name)) {
                return true;
            }
        }
        return false;
    }

    /** How many records one shows that only says whether there are any: one or none. Null when its answer is not there, or does not say. */
    private function found(): ?int
    {
        if (!$this->cells) {
            return null;
        }
        $none = in_array(self::cell($this->cells[0]), self::NONE, true);
        return $none && $this->answer === self::SOME ? null : (int) !$none;
    }

    /**
     * The rows that came back, as far as their columns are known by $back, and whether there was more than is kept.
     *
     * @param list<?array{string,bool,bool}> $back {@see self::back()}
     * @return array{list<array>,bool}
     */
    private function rows(array $back): array
    {
        if ($this->several) {
            return [[], false];
        }
        $width = max(1, count($this->labels));
        $more = count($this->cells) > self::MAX_ROWS * $width;
        $columns = [];
        foreach ($back as $at => $of) {
            if ($of === null || isset($columns[$of[0]])) {
                continue;
            }
            if (count($columns) === self::MAX_COLUMNS) {
                $more = true;
                break;
            }
            $columns[$of[0]] = [$at, $of[1]];
        }
        $out = [];
        for ($row = 0, $n = min(self::MAX_ROWS, intdiv(count($this->cells), $width)); $row < $n; ++$row) {
            $record = [];
            foreach ($columns as $column => [$at, $hidden]) {
                $record[$column] = self::unless(self::cell($this->cells[$row * $width + $at]) ?? self::NOTHING, $hidden);
            }
            $out[] = $record;
        }
        return [$out, $more];
    }

    /** The names and the encoded cells of encoded Rows. @return array{list<string>,list<string>} */
    private static function decoded(#[\SensitiveParameter] string $rows): array
    {
        $labels = $cells = [];
        foreach (Wire::fields($rows, PHP_INT_MAX) as [$tag, $type, $value]) {
            if ($tag <= 2 && $type !== 2) {
                throw new UnexpectedValueException('Invalid rows');
            }
            if ($tag === 1) {
                $labels[] = self::utf8($value);
            } elseif ($tag === 2) {
                $cells[] = $value;
            }
        }
        return [$labels, $cells];
    }

    // Records

    private static function knownId(array $record): ?string
    {
        return self::known($record['id'] ?? null);
    }

    /**
     * A record and what became of it: what it held, what it was given, whether a statement was about it alone, what tells it
     * from others: its `id`, else all that is known of it, and whether a statement looked for it by the person's `id`. What tells it
     * is null when it was created without an `id`.
     *
     * @return array{array,array,bool,?string,bool}
     */
    private static function record(array $held, array $given, bool $alone, int $did, bool $asked = false): array
    {
        $told = self::knownId($held) ?? self::knownId($given);
        if ($told === null && $did !== self::CREATED) {
            // In the order of their names: another statement can list the same columns in another one.
            $all = $held;
            ksort($all, SORT_STRING);
            $told = '';
            foreach ($all as $name => $value) {
                $told .= "$name\0$value[0]\0" . self::known($value) . "\0";
            }
        }
        return [$held, $given, $alone, $told, $asked];
    }

    /**
     * That there is nothing of the person $me, encoded, when it was looked for by their `id`, and what else the records were asked to hold.
     * Null when that is something of which it cannot be told whether all records hold it.
     *
     * @param array{list<array>,list<array>} $sought what a statement looked for and did not find (`Sought`): the comparisons and the rest of
     *     its condition, as {@see self::conditions()} has them
     * @param array<array{int,string}> $who
     */
    private function missing(array $sought, string $kind, array $me, array $who): ?string
    {
        [$compared, $rest] = $sought;
        $by = null;
        foreach ($compared as [$column, $values, $of]) {
            if ($column !== 'id' && count($values) === 1 && self::same($values[0], $me)) {
                $by = $column;
                break;
            }
        }
        if ($by === null) {
            return null;
        }
        $with = $since = $filled = [];
        foreach ($compared as [$column, $values, $from]) {
            if ($column === $by) {
                continue;
            }
            $value = $values[0];
            // It looked for one record, or for something else that has the same number.
            if (count($values) !== 1 || $column === 'id' || self::same($value, $me)) {
                return null;
            }
            // The company that the person is of too leaves out nothing of theirs.
            $own = !is_string($from) ? $column : (strncasecmp($column, "{$from}_", strlen($from) + 1) === 0 ? substr($column, strlen($from) + 1) : null);
            if ($own !== null && self::names($value) && ($who[$own] ?? null) === $value) {
                continue;
            }
            $hash = self::state($value) ? $this->short("#access.$kind.$column", $value[1]) : 0;
            if ($hash === 0 && $value[0] > self::YES) {
                return null;
            }
            // By column, form and hash.
            $with["$column\0" . chr($value[0]) . pack('J', $hash)] = Pb::str(1, $column) . Pb::uint(2, $value[0]) . Pb::fixed64(3, $hash);
        }
        // What is compared with a value holds something.
        $holds = array_column($compared, 0);
        foreach ($rest as $one) {
            [$is, $column] = $one;
            if ($is === self::SINCE) {
                $since[] = $column;
            } elseif ($is === self::FILLED || ($one[2] === self::MAIN && $of === self::MAIN)) {
                // By a link these records name one of another table themselves: one in which that is empty is left out.
                if (!in_array($column, $holds, true)) {
                    $filled[] = $column;
                }
            } elseif (!($one[2] === $of && $one[3] === self::MAIN) && !($one[2] === self::MAIN && $one[3] === $of)) {
                // Another table names these, and may not name some. Else it is how they are the person's: what holds the person's `id` names
                // them, or they name that.
                return null;
            }
        }
        $since = array_unique($since);
        $filled = array_unique($filled);
        if (count($since) + count($filled) > self::MAX_COLUMNS) {
            return null;
        }
        $out = Pb::str(1, $by);
        ksort($with, SORT_STRING);
        foreach ($with as $asked) {
            $out .= Pb::bytes(2, $asked);
        }
        foreach ([3 => $since, 4 => $filled] as $tag => $columns) {
            sort($columns, SORT_STRING);
            foreach ($columns as $column) {
                $out .= Pb::str($tag, $column);
            }
        }
        return $out;
    }

    /**
     * What the request knows by now of each record of a kind that it did not delete, going by those of $order, the newest last: what was
     * read or given last counts.
     *
     * @param list<array{int,int}> $order places of a group and of a record in it
     * @return array<array>
     */
    private static function knownRecords(array $groups, array $order): array
    {
        $all = $deleted = [];
        foreach (array_reverse($order) as [$g, $r]) {
            [$held, $given, , $told] = $groups[$g]['records'][$r];
            // Of what came before it was deleted nothing counts.
            if ($told === null || isset($deleted[$told])) {
                continue;
            }
            if ($groups[$g]['did'] === self::DELETED) {
                $deleted[$told] = true;
                continue;
            }
            $all[$told] ??= [];
            self::fill($all[$told], $given);
            self::fill($all[$told], $held);
        }
        return array_filter($all);
    }

    /**
     * The records the statements read and changed, per deed and kind, whether anything was left out, and the names that a
     * statement gave to a hidden column, or can have given to one.
     *
     * @param list<string> $statements
     * @param ?array{int,string} $me the person's `id`, if it names them
     * @return array{list<array{did:int,kind:string,count:int,records:list<array{array,array,bool,?string,bool}>,sought:list<array>}>,bool,
     *     array<true>}
     */
    private function records(array $statements, ?array $me): array
    {
        $groups = $masks = [];
        // By kind, the places of its records in the order they came, and by what tells it the last place of each.
        $order = $last = [];
        $partial = count($statements) > self::MAX_STATEMENTS;
        foreach (array_slice($statements, 0, self::MAX_STATEMENTS) as $statement) {
            if (!$this->statement($statement)) {
                $partial = true;
                foreach ($this->labels as $label) {
                    if (($name = self::name($label)) !== null) {
                        $masks[$name] = true;
                    }
                }
                continue;
            }
            [$did, $kind, $count] = [$this->did, $this->main[1], $this->count];
            // Of one whose answer is not there nothing is known.
            $whether = $this->answer !== self::RECORDS;
            $found = $whether ? $this->found() : $count;
            if ($found === null) {
                continue;
            }
            $back = [];
            if (!$whether) {
                $back = $this->back();
                $masks += $this->masks($back);
            }
            // One that says nothing of records, or met none.
            if ($kind === null || ($found === 0 && $did !== self::READ)) {
                continue;
            }
            // Without the person's `id` nothing is missing of them.
            $nothing = $did === self::READ && $found === 0 && $me !== null;
            [['compared' => $conditions, 'whole' => $whole, 'rest' => $rest], $given, $listed, $more] = $this->read($nothing);
            [$of, $cut] = $this->rows($back);
            if ($found === 0) {
                $of = [];
            }
            $partial = $partial || $more || $cut || count($this->bound) > self::MAX_BOUND;
            // A count above PHP_INT_MAX is negative here.
            $alone = $count === 0 || $count === 1;
            $records = [];
            if ($did === self::CREATED) {
                // Some of those it lists were there already (`ON CONFLICT DO NOTHING`), and nothing says which.
                if ($count >= 0 && $count < $listed) {
                    $given = [];
                    $partial = true;
                }
                $n = max(count($given), count($of));
                for ($i = 0; $i < $n; ++$i) {
                    $gives = $given[$i] ?? [];
                    $id = self::knownId($gives) === null ? $of[$i]['id'] ?? null : null;
                    $records[] = self::record($id === null ? [] : ['id' => $id], $gives, $alone && $n === 1, $did);
                }
            } else {
                $certain = [];
                $asked = false;
                $looks = $did === self::READ && !$this->made && $me !== null;
                foreach ($conditions as [$column, $values]) {
                    if (count($values) === 1) {
                        $certain[$column] ??= $values[0];
                        $asked = $asked || ($looks && $column !== 'id' && self::same($values[0], $me));
                    }
                }
                $given = $given[0] ?? [];
                $known = $did === self::READ ? [] : self::knownRecords($groups, $order[$kind] ?? []);
                // What comes back of a change is what the record became.
                foreach ($given ? $of : [] as $i => $record) {
                    $of[$i] = array_diff_key($record, $given);
                }
                if ($did !== self::READ && !$of && self::knownId($certain) === null) {
                    // Those that the condition names: all it says is known to hold.
                    if ($whole) {
                        $of = array_values(array_filter($known, static fn(array $was): bool => self::holds($was, $conditions)));
                    }
                    foreach ($of ? [] : $conditions as [$column, $ids]) {
                        if ($column === 'id' && ($count < 0 || count($ids) <= $count)) {
                            $of = array_map(static fn(array $id): array => ['id' => $id], array_slice($ids, 0, self::MAX_RECORDS + 1));
                            break;
                        }
                    }
                }
                if (!$of && $did !== self::READ) {
                    $of[] = [];
                }
                foreach ($of as $held) {
                    // What the condition says is so now, whatever was read before.
                    $partial = self::fill($held, $certain) || $partial;
                    $id = self::knownId($held);
                    foreach ($id === null ? [] : $known as $was) {
                        if (self::knownId($was) === $id) {
                            $partial = self::fill($held, $was) || $partial;
                            break;
                        }
                    }
                    $records[] = self::record($held, $given, $alone, $did, $asked);
                }
            }
            for ($at = 0; isset($groups[$at]) && ($groups[$at]['did'] !== $did || $groups[$at]['kind'] !== $kind); ++$at);
            if ($at === count($groups)) {
                if ($at === self::MAX_TOUCHED) {
                    $partial = true;
                    continue;
                }
                $groups[$at] = ['did' => $did, 'kind' => $kind, 'count' => 0, 'records' => [], 'sought' => []];
            }
            $groups[$at]['count'] = self::sum($groups[$at]['count'], $found);
            if ($nothing && $rest !== null) {
                $groups[$at]['sought'][] = [$conditions, $rest];
            }
            foreach ($records as $record) {
                $r = count($groups[$at]['records']);
                // The same record read again is one, of which more may be known now, unless it became another meanwhile.
                [$g, $same] = $did === self::READ ? $last[$kind][$record[3]] ?? [-1, 0] : [-1, 0];
                if ($g === $at) {
                    $one = $groups[$at]['records'][$same];
                    if (self::agree($record[0], $one[0])) {
                        $partial = self::fill($one[0], $record[0]) || $partial;
                        $one[2] = $one[2] || $record[2];
                        $one[4] = $one[4] || $record[4];
                        $groups[$at]['records'][$same] = $one;
                        continue;
                    }
                }
                if ($r === self::MAX_RECORDS) {
                    $partial = true;
                    break;
                }
                $order[$kind][] = [$at, $r];
                if ($record[3] !== null) {
                    $last[$kind][$record[3]] = [$at, $r];
                }
                $groups[$at]['records'][] = $record;
            }
        }
        return [$groups, $partial, $masks];
    }

    /** Whether two records hold the same where both hold something. */
    private static function agree(array $a, array $b): bool
    {
        foreach ($a as $column => $value) {
            if (($b[$column] ?? $value) !== $value) {
                return false;
            }
        }
        return true;
    }

    /** Whether all that $conditions say is known to hold for a record. */
    private static function holds(array $was, array $conditions): bool
    {
        foreach ($conditions as [$column, $values]) {
            // What is only something is never known to be the same.
            if (($was[$column] ?? self::SOMETHING)[0] === self::OTHER || !in_array($was[$column], $values, true)) {
                return false;
            }
        }
        return true;
    }

    /** $a + $b as unsigned integers of 64 bits, at most the highest. */
    private static function sum(int $a, int $b): int
    {
        if ($a >= 0 && $b >= 0 && $a <= PHP_INT_MAX - $b) {
            return $a + $b;
        }
        $low = ($a & 0xffffffff) + ($b & 0xffffffff);
        $high = ($a >> 32 & 0xffffffff) + ($b >> 32 & 0xffffffff) + ($low >> 32);
        return $high >> 32 ? -1 : $high << 32 | ($low & 0xffffffff);
    }

    /**
     * The columns of the person that say who, or what sort of person, they are, and those that hold nothing. One counts whose name is a
     * plain one: the text of an expression can hold a value, and MySQL calls a value by itself.
     *
     * @return array<array{int,string}>
     */
    private function person(#[\SensitiveParameter] string $who): array
    {
        [$labels, $cells] = self::decoded($who);
        $out = [];
        foreach ($labels as $at => $label) {
            $column = isset($cells[$at]) ? self::name($label) : null;
            if ($column === null || isset($out[$column]) || !(preg_match('/^[A-Za-z_][0-9A-Za-z_$-]*+$/D', $label)
                || preg_match('/^[\p{Alphabetic}_][\p{Alphabetic}\p{N}_$-]*+$/Du', $label))) {
                continue;
            }
            $value = self::cell($cells[$at]) ?? self::NOTHING;
            if ($value[0] !== self::OTHER && $value[1] !== $label && !$this->sensitive($label) && !$this->redacted('who', $column)) {
                $out[$column] = $value;
            }
        }
        return $out;
    }

    /** Their `id`, if it names them. @return ?array{int,string} */
    private static function me(array $who): ?array
    {
        return isset($who['id']) && self::names($who['id']) ? $who['id'] : null;
    }

    /** Whether they say nothing of anybody. */
    private static function nobody(array $who): bool
    {
        return !array_filter($who, static fn(array $value): bool => $value[0] !== self::EMPTY);
    }

    // What leaves

    /** An encoded Access as an ObservedAccess in field $field; '' when it names nobody. */
    public function observe(int $field, #[\SensitiveParameter] string $access): string
    {
        $who = null;
        $statements = $claims = [];
        $partial = false;
        foreach (Wire::fields($access) as [$tag, $type, $value]) {
            if ($tag <= 4 && $type !== ($tag === 4 ? 0 : 2)) {
                throw new UnexpectedValueException('Invalid access');
            }
            match ($tag) {
                1 => $who .= $value,
                2 => $statements[] = $value,
                3 => $claims[] = $value,
                4 => $partial = $value !== 0,
                default => null,
            };
        }
        if ($who === null) {
            return '';
        }
        $this->sensitive = [];
        $who = $this->person($who);
        // Of nobody nothing counts, so then no statement is read.
        if (self::nobody($who)) {
            return '';
        }
        [$groups, $left, $masks] = $this->records($statements, self::me($who));
        // Nothing of a request stays behind for the next.
        $this->t = $this->bound = $this->names = $this->labels = $this->cells = $this->closed = $this->said = $this->items = [];
        // Names that this request gave to something hidden say nothing of a person, but for the `id` by which the service itself knows them.
        unset($masks['id']);
        $who = array_diff_key($who, $masks);
        if (self::nobody($who)) {
            return '';
        }
        // Those that hold nothing come last.
        uasort($who, static fn(array $a, array $b): int => ($a[0] === self::EMPTY) <=> ($b[0] === self::EMPTY));
        $more = count($who) > self::MAX_WHO;
        $who = array_slice($who, 0, self::MAX_WHO, true);
        $partial = $partial || $left || $more || count($claims) > self::MAX_CLAIMS;
        $out = '';
        foreach ($who as $name => $value) {
            $text = self::known($value);
            $out .= Pb::bytes(1, Pb::str(1, (string) $name) . Pb::uint(2, $value[0])
                . Pb::fixed64(3, $text === null ? 0 : $this->short("#access.who.$name", $text)));
        }
        $me = self::me($who);
        // The person's `id` stands before each thing they met: equal hashes say that this person met it again, and nothing of anybody else.
        $this->me = $me === null ? '' : "$me[1]\0";
        foreach ($groups as $group) {
            $out .= Pb::bytes(2, $this->touched($group, $me, $who, $partial));
        }
        $this->me = '';
        $this->met = [];
        $said = 0;
        foreach ($claims as $claim) {
            $of = Wire::one($claim, [1 => 2, 2 => 0, 3 => 2]);
            $kind = self::utf8($of[3] ?? '');
            if (self::named(self::utf8($of[1] ?? '')) && ($kind === '' || self::named($kind)) && $said++ < self::MAX_CLAIMS) {
                $out .= Pb::bytes(3, Pb::str(1, $of[1]) . Pb::uint(2, (int) (($of[2] ?? 0) !== 0)) . Pb::str(3, $kind));
            }
        }
        return Pb::bytes($field, $out . Pb::uint(4, (int) $partial));
    }

    /** The first 8 bytes of a value's keyed hash. */
    private function short(string $domain, #[\SensitiveParameter] string $value): int
    {
        return unpack('J', hex2bin(substr($this->hash->value($domain, $this->redaction->told($value)), 0, 16)))[1];
    }

    /** What says that the person met this again, whatever it was a column of. */
    private function met(array $value): int
    {
        return $this->me === '' || !self::names($value) ? 0
            : $this->met[$value[1]] ??= $this->short('#access.met', $this->me . $value[1]) >> 32 & 0xffffffff;
    }

    /** @param array<array{int,string}> $who */
    private function touched(array $group, ?array $me, array $who, bool &$partial): string
    {
        ['did' => $did, 'kind' => $kind, 'records' => $records] = $group;
        $missing = $columns = [];
        foreach ($me === null ? [] : $group['sought'] as $sought) {
            $one = $this->missing($sought, $kind, $me, $who);
            if ($one !== null) {
                $missing[$one] = true;
            }
        }
        $who = array_values($who);
        $given = 0;
        foreach ([1, 0] as $side) {
            foreach ($records as $record) {
                foreach ($record[$side] as $name => $_) {
                    if (isset($columns["$side$name"])) {
                        continue;
                    }
                    if (count($columns) === self::MAX_COLUMNS) {
                        $partial = true;
                        break 2;
                    }
                    $columns["$side$name"] = [(string) $name, $side];
                }
            }
            $given = $side ? count($columns) : $given;
        }
        $places = $codes = [];
        $forms = $hashes = $same = $cells = $ids = $alone = $met = $asked = '';
        foreach ($records as $record) {
            foreach ($columns as [$name, $side]) {
                $value = $record[$side][$name] ?? null;
                $place = 0;
                if ($value !== null) {
                    $code = $codes["$name\0$value[0]$value[1]"] ??= $this->code($value, $who, "#access.$kind.$name");
                    $place = $places["$code[0] $code[1] $code[2] $code[3]"] ?? 0;
                    if ($place === 0) {
                        if (count($places) === self::MAX_VALUES) {
                            $partial = true;
                        } else {
                            $place = $places["$code[0] $code[1] $code[2] $code[3]"] = count($places) + 1;
                            $forms .= chr($code[0]);
                            $hashes .= Pb::varint($code[1]);
                            $same .= Pb::varint($code[2]);
                            $met .= pack('V', $code[3]);
                        }
                    }
                }
                $cells .= Pb::varint($place);
            }
            $ids .= pack('P', $record[3] === null ? 0 : $this->short("#record.$kind", (string) $record[3]));
            $alone .= chr((int) $record[2]);
            $asked .= chr((int) $record[4]);
        }
        $out = Pb::uint(1, $did) . Pb::str(2, $kind) . Pb::uint(3, $group['count']);
        foreach ($columns as [$name]) {
            $out .= Pb::str(4, $name);
        }
        $out .= Pb::uint(5, $given);
        foreach ([6 => $forms, 7 => $hashes, 8 => $same, 9 => $cells, 10 => $ids, 11 => $alone, 12 => $met, 13 => $asked] as $tag => $packed) {
            $out .= $packed === '' ? '' : Pb::bytes($tag, $packed);
        }
        foreach ($missing as $one => $_) {
            $out .= Pb::bytes(14, $one);
        }
        return $out;
    }

    /**
     * What is said of one value: its form, the hash of a state, a bit for each of the person's own that is the same, and what says that
     * they met it again.
     *
     * @return array{int,int,int,int}
     */
    private function code(array $value, array $who, string $domain): array
    {
        $bits = 0;
        foreach (self::names($value) ? $who : [] as $n => $own) {
            $bits |= (int) self::same($own, $value) << $n;
        }
        return [$value[0], self::state($value) ? $this->short($domain, $value[1]) : 0, $bits, $this->met($value)];
    }
}
