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
    /** A longer statement writes or lists many records at once; it is left out. */
    private const MAX_SQL = 64 << 10;
    /** Parentheses around a condition or a value, then those of a whole statement, and its names times its tables. */
    private const MAX_DEPTH = 8;
    private const MAX_NESTED = 64;
    private const MAX_NAMED = 16 << 10;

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
    /** Letters are those without an accent and those of Latin-1 with one, but `×` and `÷`. */
    private const WORDS = '/^(?:(?:[a-z]|\xc3[\x9f-\xb6\xb8-\xbf])(?:[a-z0-9_.:-]|\xc3[\x9f-\xb6\xb8-\xbf])*+'
        . '|(?:[A-Z]|\xc3[\x80-\x96\x98-\x9e])(?:[A-Z0-9_.:-]|\xc3[\x80-\x96\x98-\x9e])*+)$/D';

    // Sets of words and operators, as {@see self::outside()} takes them.
    private const COMMA = [',' => 1];
    /** What ends a condition or a list of tables. */
    private const ENDS = ['GROUP' => 1, 'ORDER' => 1, 'LIMIT' => 1, 'RETURNING' => 1, 'OFFSET' => 1, 'HAVING' => 1, 'UNION' => 1, 'EXCEPT' => 1,
        'INTERSECT' => 1, 'FOR' => 1, 'WINDOW' => 1, 'FETCH' => 1, 'LOCK' => 1, 'INTO' => 1];
    /** What ends an item of a list of what to select. */
    private const ENDS_ITEM = ['FROM' => 1, 'INTO' => 1, 'WHERE' => 1, 'LIMIT' => 1, 'ORDER' => 1];

    // The statement being read (`Text`).
    /** @var list<array{int,string,string}> {@see Sql::tokens()} */
    private array $t = [];
    private int $did = 0;
    /** @var array{kind:string,called:string,end:int,joined:bool} the main table, what the rest calls it, where that ends, and whether
     *     it reads others beside it */
    private array $table = ['kind' => '', 'called' => '', 'end' => 0, 'joined' => false];
    /** @var list<int> of each token, how many `?` came before it */
    private array $asked = [];
    /** @var ?array<int,?int> {@see self::bracket()} */
    private ?array $brackets = null;
    private bool $mysql = false;
    /** @var list<?array{int,string}> the values sent beside it */
    private array $bound = [];
    /** @var array<int> the places of those with a name */
    private array $names = [];
    private int $count = 0;
    private string $rows = '';
    /** It brings queries together (`UNION`): nothing says which of them a row is from. */
    private bool $several = false;
    /** @var array<true> the names in it */
    private array $said = [];
    /** @var array<true> and the tables among them */
    private array $tables = [];
    /** @var array<true> the names in it that are secret, as it spells them, or that a rule redacts in one of its tables */
    private array $secret = [];
    /** @var array<bool> names that come back and that it made itself, with whether a secret one is in what it was made of */
    private array $made = [];
    /** Every other name that comes back is the schema's. */
    private bool $all = false;

    /** @var array<bool> what {@see self::sensitive()} and {@see self::redacted()} said during this request */
    private array $sensitive = [];
    private array $redacted = [];

    public function __construct(private readonly Hashes $hash, private readonly Redaction $redaction)
    {
    }

    // Values

    private static function utf8(string $text): string
    {
        // Rust refuses the whole event too.
        return preg_match('//u', $text) ? $text : throw new UnexpectedValueException('Invalid text in access');
    }

    /** @return ?array{int,string} */
    private static function cell(string $cell): ?array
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
    private static function seen(string $s): array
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
    private static function form(string $s): int
    {
        $n = strlen($s);
        return match (true) {
            $n === 0 => self::EMPTY,
            $n > 64 => self::OTHER,
            $s === '0' || preg_match('/^-?[1-9][0-9]{0,17}$/D', $s) === 1 => self::NUMBER,
            $n >= 16 && preg_match('/^[0-9A-Za-z_-]++$/D', $s) === 1 && preg_match_all('/[0-9]/', $s) >= 3 => self::KEY,
            $n <= 32 && preg_match(self::WORDS, $s) === 1 => self::WORD,
            default => self::OTHER,
        };
    }

    private static function named(string $s): bool
    {
        return $s !== '' && strlen($s) <= self::MAX_NAME && !preg_match('/[\x00-\x1f\x7f]|\xc2[\x80-\x9f]/', $s);
    }

    /** The name a column is compared by, in small letters and without dots; null for one that no schema has. */
    private static function name(string $s): ?string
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
        return $this->redacted["$table.$column"] ??= $this->redaction->hides($table, $column);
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
     * @return ?bool false for one that says nothing of records; null for one that is too long or has no end, or a text of several
     */
    private function statement(#[\SensitiveParameter] string $of): ?bool
    {
        [$text, $this->mysql, $this->count, $this->rows] = ['', false, 0, ''];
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
                6 => $this->rows .= $value,
                default => null,
            };
        }
        if (strlen($text) > self::MAX_SQL || ($t = Sql::tokens($text, $this->mysql)) === null) {
            return null;
        }
        while ($t && end($t)[2] === ';') {
            array_pop($t);
        }
        $this->t = $t;
        // Those around the whole of it, or around the first of several queries.
        for ($n = 0; $n < self::MAX_DEPTH && $this->op(0, '('); ++$n) {
            $end = $this->closed(0);
            if ($end === null) {
                return null;
            }
            array_splice($this->t, $end - 1, 1);
            array_shift($this->t);
        }
        $this->brackets = null;
        $this->asked = [];
        $asked = $depth = $deepest = 0;
        foreach ($this->t as [, , $is]) {
            $this->asked[] = $asked;
            if ($is === '?') {
                ++$asked;
            } elseif ($is === '(') {
                $deepest = max($deepest, ++$depth);
            } elseif ($is === ')') {
                --$depth;
            } elseif ($is === ';') {
                return null;
            }
        }
        if ($deepest > self::MAX_NESTED) {
            return null;
        }
        $this->did = self::DEEDS[$this->t[0][2] ?? ''] ?? 0;
        if ($this->did === 0) {
            return false;
        }
        foreach ($names as $n => $name) {
            if ($n < self::MAX_BOUND && $n < count($this->bound)) {
                $this->names[$name] = $n; // the last of a name counts
            }
        }
        $this->said = $this->secret = [];
        $table = match ($this->did) {
            self::CREATED => $this->table(1, 'INTO'),
            self::CHANGED => $this->table(1),
            default => ($k = $this->outside(1, count($this->t), ['FROM' => 1])) === null ? null : $this->table($k + 1),
        };
        if ($table === null) {
            return false;
        }
        $this->table = $table;
        $this->tables = [self::name($table['kind']) => true];
        foreach (Sql::tables($this->t, $this->mysql) as $name) {
            if (($name = self::name($name)) !== null) {
                $this->tables[$name] = true;
            }
        }
        $this->several = false;
        foreach ($this->t as $k => [, , $is]) {
            $this->several = $this->several || $is === 'UNION' || $is === 'EXCEPT' || $is === 'INTERSECT';
            $spelled = $this->called($k);
            if ($spelled === null || ($plain = self::name($spelled)) === null) {
                continue;
            }
            $known = isset($this->said[$plain]);
            if ($known && $plain === $spelled) {
                continue;
            }
            if ($this->sensitive($spelled) || (!$known && $this->anywhere($plain))) {
                $this->secret[$plain] = true;
            }
            if ($known) {
                continue;
            }
            if ((count($this->said) + 1) * count($this->tables) > self::MAX_NAMED) {
                return null;
            }
            $this->said[$plain] = true;
        }
        $this->select();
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
        return $name === null || $this->mysql || $this->t[$k][2] === '' ? $name : strtolower($name);
    }

    /**
     * The first token of $from..$to outside parentheses that is one of $of.
     *
     * @param array<string,int> $of words and operators as keys
     */
    private function outside(int $from, int $to, array $of): ?int
    {
        $t = $this->t;
        for ($depth = 0, $k = $from; $k < $to; ++$k) {
            $is = $t[$k][2];
            if ($is === '(') {
                ++$depth;
            } elseif ($is === ')') {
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

    /** Behind the parenthesis that closes the one at $k. */
    private function closed(int $k): ?int
    {
        for ($depth = 0, $n = count($this->t); $k < $n; ++$k) {
            $depth += (int) $this->op($k, '(') - (int) $this->op($k, ')');
            if ($depth === 0) {
                return $k + 1;
            }
        }
        return null;
    }

    /**
     * The table named from $k on; of an `UPDATE` or `DELETE` too, whether another one takes part.
     *
     * @return ?array{kind:string,called:string,end:int,joined:bool}
     */
    private function table(int $k, string $skip = ''): ?array
    {
        [$kind, $read] = Sql::table($this->t, $k, $this->mysql, $skip) ?? [null, 0];
        if ($kind === null || !self::named($kind)) {
            return null;
        }
        for ($at = $read - 1; $this->called($at) !== $kind; --$at);
        for ($end = $at + 1; $this->op($end, ']') || $this->op($end, ')'); ++$end);
        $called = $this->folded($at);
        $alias = $end + (int) $this->word($end, 'AS');
        if (!$this->word($alias, 'SET', 'VALUES', 'VALUE', 'OVERRIDING', 'PARTITION') && ($own = $this->folded($alias)) !== null) {
            $called = $own;
            $end = $alias + 1;
        }
        $to = count($this->t);
        $list = $this->outside($end, $to, self::ENDS + ['WHERE' => 1, 'SET' => 1]) ?? $to;
        $joined = $this->outside($end, $list, [',' => 1, 'JOIN' => 1, 'STRAIGHT_JOIN' => 1, 'USING' => 1]) !== null;
        for ($k = $this->outside($end, $to, ['SET' => 1]); !$joined && $k !== null; ++$k) {
            if (($k = $this->outside($k, $to, ['FROM' => 1])) === null) {
                break;
            }
            $joined = !$this->word($k - 1, 'DISTINCT');
        }
        return ['kind' => strtr($kind, '.', '_'), 'called' => $called, 'end' => $end, 'joined' => $joined];
    }

    /**
     * The column named at $k, a qualified name's last part, where it ends, and whether it is the main table's for certain.
     *
     * @return ?array{string,int,bool}
     */
    private function column(int $k): ?array
    {
        if ($this->called($k) === null) {
            return null;
        }
        $first = $k;
        while ($this->op($k + 1, '.') && $this->called($k + 2) !== null) {
            $k += 2;
        }
        $own = $k === $first ? !$this->table['joined'] : $this->folded($k - 2) === $this->table['called'];
        $name = self::name($this->called($k));
        return $name === null ? null : [$name, $k + 1, $own];
    }

    /** Behind the next `]` from $k on. They are looked up once: a statement can have many casts without one. */
    private function bracket(int $k): ?int
    {
        if ($this->brackets === null) {
            $this->brackets = [];
            for ($next = null, $i = count($this->t) - 1; $i >= 0; --$i) {
                $next = $this->t[$i][2] === ']' ? $i + 1 : $next;
                $this->brackets[$i] = $next;
            }
        }
        return $this->brackets[$k];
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
        while ($this->op($end, '::')) {
            $end += 2;
            while ($this->op($end, '.')) {
                $end += 2;
            }
            if ($this->op($end, '(') && ($end = $this->closed($end)) === null) {
                return null;
            }
            while ($this->op($end, '[')) {
                if (($end = $this->bracket($end)) === null) {
                    return null;
                }
            }
        }
        return [$value, $end];
    }

    /**
     * What the records hold that the condition $from..$to selects: comparisons with a value that `AND` joins, also within
     * parentheses. Of alternatives nothing is certain, nor of a column that can be another table's.
     *
     * @param list<array{string,list<array{int,string}>}> $out a column with one of these values
     * @return bool whether the condition says no more
     */
    private function conditions(int $from, int $to, int $depth, array &$out): bool
    {
        if ($depth === self::MAX_DEPTH || $this->outside($from, $to, ['OR' => 1, 'XOR' => 1, '||' => 1]) !== null) {
            return false;
        }
        $whole = true;
        foreach ($this->parts($from, $to, ['AND' => 1, '&&' => 1]) as [$a, $b]) {
            if ($this->op($a, '(') && $this->closed($a) === $b) {
                $whole = $this->conditions($a + 1, $b - 1, $depth + 1, $out) && $whole;
            } elseif (count($out) <= self::MAX_COLUMNS && ($compared = $this->compared($a, $b)) !== null) {
                $out[] = $compared;
            } else {
                $whole = false;
            }
        }
        return $whole;
    }

    /** The value that fills $from..$to, null for NULL; false for anything else. @return array{int,string}|false|null */
    private function whole(int $from, int $to): array|false|null
    {
        $value = $this->value($from);
        return $value !== null && $value[1] === $to ? $value[0] : false;
    }

    /** @return ?array{string,list<array{int,string}>} */
    private function compared(int $a, int $b): ?array
    {
        [$column, $k, $own] = $this->column($a) ?? ['', $b, false];
        if (!$own || $k >= $b) {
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
        return $values ? [$column, $values] : null;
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
            [$column, $k, $own] = $this->column($a) ?? ['', -1, false];
            // One without its table is the main one's, where a statement changes one only.
            if ($this->op($k, '=') && ($own || !$this->op($a + 1, '.')) && ($value = $this->expression($k + 1, $b)) !== null) {
                $out[] = [$column, $value];
            }
        }
        return $out;
    }

    /** The records an `INSERT` lists, and whether there are more than are kept. @return array{list<list<array{string,array}>>,bool} */
    private function created(): array
    {
        $k = $this->table['end'];
        $n = count($this->t);
        $set = $this->outside($k, $n, ['SET' => 1, 'VALUES' => 1, 'VALUE' => 1, 'SELECT' => 1, 'ON' => 1]);
        if ($set !== null && $this->word($set, 'SET')) {
            return [[$this->assigned($set + 1, $this->outside($set + 1, $n, ['ON' => 1, 'RETURNING' => 1, 'AS' => 1]) ?? $n)], false];
        }
        $end = $this->op($k, '(') ? $this->closed($k) : null;
        if ($end === null) {
            return [[], false];
        }
        $columns = [];
        foreach ($this->parts($k + 1, $end - 1, self::COMMA) as [$a, $b]) {
            $name = $a + 1 === $b ? $this->called($a) : null;
            $columns[] = $name === null ? null : self::name($name);
        }
        $values = $this->outside($end, $n, ['VALUES' => 1, 'VALUE' => 1, 'SELECT' => 1]);
        if ($values === null || $this->word($values, 'SELECT')) {
            return [[], false];
        }
        $out = [];
        for ($k = $values + 1; $this->op($k, '(') && ($end = $this->closed($k)) !== null; $k = $end + (int) $this->op($end, ',')) {
            if (count($out) === self::MAX_RECORDS) {
                return [$out, true];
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
        return [$out, false];
    }

    /**
     * The statement as deeds.
     *
     * @return array{list<array{string,list<array{int,string}>}>,bool,list<array>,bool} what a record holds going by the condition,
     *     each comparison for itself; whether the condition says no more than these; per record it creates, or for all it changes, what
     *     it gives; and whether more was in it than is kept
     */
    private function read(): array
    {
        $end = count($this->t);
        $conditions = $listed = [];
        $whole = true;
        $more = false;
        if ($this->did === self::CREATED) {
            [$listed, $more] = $this->created();
        } else {
            $k = $this->several ? null : $this->outside(1, $end, ['WHERE' => 1]);
            $whole = $k !== null && $this->conditions($k + 1, $this->outside($k + 1, $end, self::ENDS) ?? $end, 0, $conditions);
            if ($this->did === self::CHANGED && ($k = $this->outside(1, $end, ['SET' => 1])) !== null) {
                $listed[] = $this->assigned($k + 1, $this->outside($k + 1, $end,
                    ['WHERE' => 1, 'FROM' => 1, 'RETURNING' => 1, 'ORDER' => 1, 'LIMIT' => 1]) ?? $end);
            }
        }
        if (count($conditions) > self::MAX_COLUMNS) {
            [$more, $whole] = [true, false];
            array_pop($conditions);
        }
        foreach ($conditions as [$column, &$values]) {
            if ($this->hides($column)) {
                foreach ($values as &$value) {
                    $value = self::unless($value, true);
                }
                unset($value);
            }
        }
        unset($values);
        $given = [];
        foreach ($listed as $pairs) {
            $more = $more || count($pairs) > self::MAX_COLUMNS;
            $record = [];
            foreach (array_slice($pairs, 0, self::MAX_COLUMNS) as [$column, $value]) {
                $record[$column] ??= self::unless($value, $this->hides($column));
            }
            $given[] = $record;
        }
        return [$conditions, $whole, $given, $more];
    }

    /**
     * Whether no more is told of $column than that it holds something: its name is secret, a rule redacts it in one of the
     * tables, or the statement made it, and names one of those.
     */
    private function hides(string $column): bool
    {
        if (isset($this->said[$column])) {
            return isset($this->secret[$column]) || ($this->secret && isset($this->made[$column]));
        }
        return $this->sensitive($column) || $this->anywhere($column);
    }

    /** Finds what it selects, in the queries inside it too. */
    private function select(): void
    {
        $this->made = [];
        $all = $bare = false;
        // Per open parenthesis, where the item began that is being read; none outside a list of what to select.
        $items = [null];
        $last = 0;
        $t = $this->t;
        for ($k = 0, $n = count($t); $k <= $n; ++$k) {
            $is = $t[$k][2] ?? '';
            if ($items[$last] !== null && ($k === $n || $is === ',' || $is === ')'
                || (isset(self::ENDS_ITEM[$is]) && ($t[$k - 1][2] ?? '') !== 'DISTINCT'))) {
                $a = $items[$last];
                $items[$last] = null;
                if ($a < $k) {
                    $this->item($a, $k, $all, $bare);
                    if ($is === ',') {
                        $items[$last] = $k + 1;
                    }
                }
            }
            if ($is === '(') {
                $items[++$last] = null;
            } elseif ($is === ')' && $last > 0) {
                --$last;
            } elseif ($is === 'SELECT' || $is === 'RETURNING') {
                $items[$last] = $k + 1;
            }
        }
        $this->all = $all && !$bare;
    }

    /** What comes back of the item $a..$k of such a list. */
    private function item(int $a, int $k, bool &$all, bool &$bare): void
    {
        $before = $this->t[$k - 2] ?? null;
        $alias = $k >= $a + 2 && ($before[2] === ')' || $before[0] !== Sql::OP) ? $this->called($k - 1) : null;
        $alias = $alias === null ? null : self::name($alias);
        if ($alias === null && $this->op($k - 1, '*')) {
            $all = true;
            return;
        }
        $made = $alias !== null;
        $names = [];
        $secret = false;
        for ($i = $a; $i < $k; ++$i) {
            $name = $this->called($i);
            if ($name === null) {
                $made = $made || !$this->word($i, '.', 'DISTINCT', 'ALL');
            } elseif (($name = self::name($name)) !== null) {
                $names[] = $name;
                $secret = $secret || isset($this->secret[$name]);
            }
        }
        if (!$made) {
            return;
        }
        $bare = $bare || $alias === null;
        foreach ($alias === null ? $names : [$alias] as $name) {
            $this->made[$name] = ($this->made[$name] ?? false) || $secret;
        }
    }

    /** The rows that came back, as far as their columns are known, and whether there was more than is kept. @return array{list<array>,bool} */
    private function rows(): array
    {
        if ($this->rows === '' || $this->several) {
            return [[], false];
        }
        [$labels, $cells] = self::decoded($this->rows);
        $width = max(1, count($labels));
        $more = count($cells) > self::MAX_ROWS * $width;
        $columns = [];
        foreach ($labels as $at => $label) {
            // An expression without a name can come back under its own text, which can hold a value. So a name counts that the
            // statement has too, or, where it selects all there is, the schema. Of two columns of one name the first is the main table's.
            $column = self::name($label);
            if ($column === null || isset($columns[$column]) || !(isset($this->said[$column])
                || ($this->all && preg_match('/^[0-9A-Za-z_$ \x80-\xff-]*+$/D', $label)))) {
                continue;
            }
            if (count($columns) === self::MAX_COLUMNS) {
                $more = true;
                break;
            }
            $columns[$column] = [$at, ($column !== $label && $this->sensitive($label)) || $this->hides($column)];
        }
        $out = [];
        for ($row = 0, $n = min(self::MAX_ROWS, intdiv(count($cells), $width)); $row < $n; ++$row) {
            $record = [];
            foreach ($columns as $column => [$at, $hidden]) {
                $record[$column] = self::unless(self::cell($cells[$row * $width + $at]) ?? self::NOTHING, $hidden);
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
     * A record and what became of it: what it held, what it was given, whether a statement was about it alone, and what tells it
     * from others: its `id`, else all that is known of it. That is null when it was created without an `id`.
     *
     * @return array{array,array,bool,?string}
     */
    private static function record(array $held, array $given, bool $alone, int $did): array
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
        return [$held, $given, $alone, $told];
    }

    /**
     * What the request knows by now of each record of a kind, going by those of $order, the newest last: what was read or given
     * last counts.
     *
     * @param list<array{int,int}> $order places of a group and of a record in it
     * @return array<array>
     */
    private static function knownRecords(array $groups, array $order): array
    {
        $all = [];
        foreach (array_reverse($order) as [$g, $r]) {
            [$held, $given, , $told] = $groups[$g]['records'][$r];
            if ($told !== null) {
                $all[$told] ??= [];
                self::fill($all[$told], $given);
                self::fill($all[$told], $held);
            }
        }
        return $all;
    }

    /**
     * The records the statements read and changed, per deed and kind, whether anything was left out, and the names under which
     * something came back that has a secret one.
     *
     * @param list<string> $statements
     * @return array{list<array{did:int,kind:string,count:int,records:list<array{array,array,bool,?string}>}>,bool,array<true>}
     */
    private function records(array $statements): array
    {
        $groups = $masks = [];
        // By kind, the places of its records in the order they came, and by what tells it the last place of each.
        $order = $last = [];
        $partial = count($statements) > self::MAX_STATEMENTS;
        foreach (array_slice($statements, 0, self::MAX_STATEMENTS) as $statement) {
            $says = $this->statement($statement);
            $partial = $partial || $says === null;
            $did = $this->did;
            // A statement that met no record did nothing.
            if (!$says || ($this->count === 0 && $did !== self::READ)) {
                continue;
            }
            $kind = $this->table['kind'];
            $count = $this->count;
            [$conditions, $whole, $given, $more] = $this->read();
            [$of, $cut] = $this->rows();
            $partial = $partial || $more || $cut || count($this->bound) > self::MAX_BOUND;
            $masks += array_filter($this->made);
            // A count above PHP_INT_MAX is negative here.
            $alone = $count === 0 || $count === 1;
            $records = [];
            if ($did === self::CREATED) {
                // Some of those it lists were there already (`ON CONFLICT DO NOTHING`), and nothing says which.
                if ($count >= 0 && $count < count($given)) {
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
                foreach ($conditions as [$column, $values]) {
                    if (count($values) === 1) {
                        $certain[$column] ??= $values[0];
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
                    $records[] = self::record($held, $given, $alone, $did);
                }
            }
            for ($at = 0; isset($groups[$at]) && ($groups[$at]['did'] !== $did || $groups[$at]['kind'] !== $kind); ++$at);
            if ($at === count($groups)) {
                if ($at === self::MAX_TOUCHED) {
                    $partial = true;
                    continue;
                }
                $groups[$at] = ['did' => $did, 'kind' => $kind, 'count' => 0, 'records' => []];
            }
            $groups[$at]['count'] = self::sum($groups[$at]['count'], $count);
            foreach ($records as $record) {
                $r = count($groups[$at]['records']);
                // The same record read again is one, of which more may be known now, unless it became another meanwhile.
                [$g, $same] = $did === self::READ ? $last[$kind][$record[3]] ?? [-1, 0] : [-1, 0];
                if ($g === $at) {
                    $one = $groups[$at]['records'][$same];
                    if (self::agree($record[0], $one[0])) {
                        $partial = self::fill($one[0], $record[0]) || $partial;
                        $one[2] = $one[2] || $record[2];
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
     * The columns of the person that say who, or what sort of person, they are, then those that hold nothing, and whether there are
     * more. One counts whose name is a plain one: the text of an expression can hold a value, and MySQL calls a value by itself.
     *
     * @param array<true> $masks names under which this request read something secret
     * @return array{array<array{int,string}>,bool}
     */
    private function person(#[\SensitiveParameter] string $who, array $masks): array
    {
        [$labels, $cells] = self::decoded($who);
        $out = $empty = [];
        $more = false;
        foreach ($labels as $at => $label) {
            $column = isset($cells[$at]) ? self::name($label) : null;
            if ($column === null || isset($out[$column]) || isset($empty[$column]) || !(preg_match('/^[A-Za-z_][0-9A-Za-z_$-]*+$/D', $label)
                || preg_match('/^[\p{Alphabetic}_][\p{Alphabetic}\p{N}_$-]*+$/Du', $label))) {
                continue;
            }
            $value = self::cell($cells[$at]) ?? self::NOTHING;
            if ($value[0] === self::OTHER || $value[1] === $label || isset($masks[$column]) || $this->sensitive($label)
                || $this->redacted('who', $column)) {
                continue;
            }
            if ($value[0] === self::EMPTY) {
                count($empty) === self::MAX_WHO ? $more = true : $empty[$column] = $value;
            } else {
                count($out) === self::MAX_WHO ? $more = true : $out[$column] = $value;
            }
        }
        if (!$out) {
            return [$out, $more];
        }
        return [array_slice($out + $empty, 0, self::MAX_WHO, true), $more || count($out) + count($empty) > self::MAX_WHO];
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
        $this->sensitive = $this->redacted = [];
        [$groups, $left, $masks] = $this->records($statements);
        [$who, $more] = $this->person($who, $masks);
        // Nothing of a request stays behind for the next.
        $this->t = $this->bound = $this->names = $this->said = $this->made = $this->secret = [];
        $this->rows = '';
        if (!$who) {
            return '';
        }
        $partial = $partial || $left || $more || count($claims) > self::MAX_CLAIMS;
        $out = '';
        foreach ($who as $name => $value) {
            $text = self::known($value);
            $out .= Pb::bytes(1, Pb::str(1, (string) $name) . Pb::uint(2, $value[0])
                . Pb::fixed64(3, $text === null ? 0 : $this->short("#access.who.$name", $text)));
        }
        foreach ($groups as $group) {
            $out .= Pb::bytes(2, $this->touched($group, array_values($who), $partial));
        }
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
    private function short(string $domain, string $value): int
    {
        return unpack('J', hex2bin(substr($this->hash->value($domain, $this->redaction->told($value)), 0, 16)))[1];
    }

    /** @param list<array{int,string}> $who */
    private function touched(array $group, array $who, bool &$partial): string
    {
        ['did' => $did, 'kind' => $kind, 'records' => $records] = $group;
        $columns = [];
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
        $forms = $hashes = $same = $cells = $ids = $alone = '';
        foreach ($records as $record) {
            foreach ($columns as [$name, $side]) {
                $value = $record[$side][$name] ?? null;
                $place = 0;
                if ($value !== null) {
                    $code = $codes["$name\0$value[0]$value[1]"] ??= $this->code($value, $who, "#access.$kind.$name");
                    $place = $places["$code[0] $code[1] $code[2]"] ?? 0;
                    if ($place === 0) {
                        if (count($places) === self::MAX_VALUES) {
                            $partial = true;
                        } else {
                            $place = $places["$code[0] $code[1] $code[2]"] = count($places) + 1;
                            $forms .= chr($code[0]);
                            $hashes .= Pb::varint($code[1]);
                            $same .= Pb::varint($code[2]);
                        }
                    }
                }
                $cells .= Pb::varint($place);
            }
            $ids .= pack('P', $record[3] === null ? 0 : $this->short("#record.$kind", (string) $record[3]));
            $alone .= chr((int) $record[2]);
        }
        $out = Pb::uint(1, $did) . Pb::str(2, $kind) . Pb::uint(3, $group['count']);
        foreach ($columns as [$name]) {
            $out .= Pb::str(4, $name);
        }
        $out .= Pb::uint(5, $given);
        foreach ([6 => $forms, 7 => $hashes, 8 => $same, 9 => $cells, 10 => $ids, 11 => $alone] as $tag => $packed) {
            $out .= $packed === '' ? '' : Pb::bytes($tag, $packed);
        }
        return $out;
    }

    /** What is said of one value: its form, the hash of a state, and a bit for each of the person's own that is the same. @return array{int,int,int} */
    private function code(array $value, array $who, string $domain): array
    {
        $bits = 0;
        foreach (self::names($value) ? $who : [] as $n => $own) {
            $bits |= (int) self::same($own, $value) << $n;
        }
        return [$value[0], self::state($value) ? $this->short($domain, $value[1]) : 0, $bits];
    }
}
