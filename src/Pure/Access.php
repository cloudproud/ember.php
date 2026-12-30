<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Otlp;
use Ember\Protobuf as Pb;
use UnexpectedValueException;

/**
 * detect::access (docs/contract.md, "Access"): what a request did with which records, and for whom. Of the values it leaves
 * their forms and keyed hashes. Function by function as in Rust. A value is `[form, text]`, with the text only where equal
 * values matter; a record is its values by column.
 *
 * @internal
 */
final class Access
{
    private const MAX_STATEMENTS = 64;
    private const MAX_ROWS = 12;
    private const MAX_CLAIMS = 32;
    private const MAX_WHO = 32;
    private const MAX_TOUCHED = 32;
    private const MAX_COLUMNS = 48;
    private const MAX_RECORDS = 24;
    private const MAX_VALUES = 255;
    private const MAX_NAME = 128;
    private const MAX_SQL = 64 << 10;

    // Did
    private const READ = 1;
    private const CREATED = 2;
    private const CHANGED = 3;
    private const DELETED = 4;

    // Form
    private const EMPTY = 1;
    private const NO = 2;
    private const YES = 3;
    private const WORD = 4;
    private const NUMBER = 5;
    private const KEY = 6;
    private const OTHER = 7;
    private const SOMETHING = [self::OTHER, ''];

    private const ROWS = [1 => 2, 2 => 2];
    private const ENDS = ['GROUP', 'ORDER', 'LIMIT', 'RETURNING', 'OFFSET', 'HAVING', 'UNION', 'EXCEPT', 'INTERSECT', 'FOR',
        'WINDOW', 'FETCH'];

    // The statement being read: its tokens, how many `?` came before each, and the values sent beside it with their names.
    private array $t = [];
    private array $asked = [];
    private array $bound = [];
    private array $names = [];
    private bool $mysql = false;

    public function __construct(private readonly Hashes $hash, private readonly Redaction $redaction)
    {
    }

    /** An encoded Access as an ObservedAccess in field $field; '' when it names nobody. */
    public function observe(int $field, #[\SensitiveParameter] string $access): string
    {
        $who = $statements = $claims = [];
        $partial = false;
        foreach (Wire::fields($access) as [$tag, $type, $value]) {
            if ($type !== ($tag === 4 ? 0 : 2)) {
                throw new UnexpectedValueException('Invalid access');
            }
            match ($tag) {
                1 => $who[] = $value,
                2 => $statements[] = $value,
                3 => $claims[] = $value,
                4 => $partial = $value !== 0,
                default => null,
            };
        }
        $person = array_filter(self::rows(implode('', $who))[0] ?? [], fn(array $value, int|string $name): bool
            => $value[0] !== self::EMPTY && $value[0] !== self::OTHER && $this->open('who', (string) $name), ARRAY_FILTER_USE_BOTH);
        $person = array_slice($person, 0, self::MAX_WHO, true);
        if (!$person) {
            return '';
        }
        $out = '';
        foreach ($person as $name => [$form, $text]) {
            $out .= Pb::bytes(1, Pb::str(1, (string) $name) . Pb::uint(2, $form) . Pb::fixed64(3, $this->short("#access.who.$name", $text)));
        }
        [$groups, $left] = $this->records($statements);
        $partial = $partial || $left || count($claims) > self::MAX_CLAIMS;
        foreach ($groups as $group) {
            $out .= Pb::bytes(2, $this->touched($group, $person, $partial));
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

    // Values

    private static function utf8(string $text): string
    {
        // Rust refuses the whole event too.
        return preg_match('//u', $text) ? $text : throw new UnexpectedValueException('Invalid text in access');
    }

    private static function named(string $name): bool
    {
        return $name !== '' && strlen($name) <= self::MAX_NAME && !preg_match('/[\x{0}-\x{1f}\x{7f}-\x{9f}]/u', $name);
    }

    /** The name a column is compared by; null for one that no schema has. */
    private static function column(?string $name): ?string
    {
        return $name !== null && self::named($name)
            ? strtr($name, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz') : null;
    }

    /** @return array{int,string} */
    private static function text(string $s): array
    {
        $n = strlen($s);
        $form = match (true) {
            $s === '' => self::EMPTY,
            $n > 64 || !preg_match('/^[0-9A-Za-z_.:-]+$/D', $s) => self::OTHER,
            $s === '0' || preg_match('/^-?[1-9][0-9]{0,17}$/D', $s) === 1 => self::NUMBER,
            $n >= 16 && !strpbrk($s, '.:') && preg_match_all('/[0-9]/', $s) >= 3 => self::KEY,
            $n <= 32 && preg_match('/^(?:[a-z][^A-Z]*|[A-Z][^a-z]*)$/D', $s) === 1 => self::WORD,
            default => self::OTHER,
        };
        return [$form, $form === self::EMPTY || $form === self::OTHER ? '' : $s];
    }

    /** @return array{int,string} */
    private static function cell(string $cell): array
    {
        // Of a oneof the last member counts.
        $value = [self::EMPTY, ''];
        foreach (Wire::fields($cell) as [$tag, $type, $of]) {
            if ($tag <= 3 && $type !== ($tag === 3 ? 2 : 0)) {
                throw new UnexpectedValueException('Invalid cell');
            }
            $value = match ($tag) {
                1 => [$of !== 0 ? self::YES : self::NO, ''],
                2 => self::text((string) (($of >> 1 & PHP_INT_MAX) ^ -($of & 1))),
                3 => self::text(self::utf8($of)),
                default => $value,
            };
        }
        return $value;
    }

    /** @return list<array<array{int,string}>> */
    private static function rows(string $rows): array
    {
        $names = $cells = [];
        foreach (Wire::fields($rows, PHP_INT_MAX) as [$tag, $type, $value]) {
            if ((self::ROWS[$tag] ?? $type) !== $type) {
                throw new UnexpectedValueException('Invalid rows');
            }
            if ($tag === 1) {
                $names[] = self::column(self::utf8($value));
            } elseif ($tag === 2) {
                $cells[] = $value;
            }
        }
        $width = max(1, count($names));
        $names = array_slice($names, 0, self::MAX_COLUMNS);
        $out = [];
        for ($row = 0; $row < self::MAX_ROWS && ($row + 1) * $width <= count($cells); ++$row) {
            $record = [];
            foreach ($names as $i => $name) {
                // Of two columns of one name the first is the main table's.
                if ($name !== null && !isset($record[$name])) {
                    $record[$name] = self::cell($cells[$row * $width + $i]);
                }
            }
            $out[] = $record;
        }
        return $out;
    }

    // Statements. Positions outside the tokens match nothing.

    private function op(int $k, string $op): bool
    {
        return Sql::op($this->t[$k] ?? null, $op);
    }

    private function word(int $k, string ...$words): bool
    {
        return Sql::is($this->t[$k] ?? null, ...$words);
    }

    /** The first token of $from..$to outside parentheses that $of holds. @param \Closure(int):bool $of */
    private function outside(int $from, int $to, \Closure $of): ?int
    {
        for ($depth = 0, $k = $from; $k < $to; ++$k) {
            if ($this->op($k, '(')) {
                ++$depth;
            } elseif ($this->op($k, ')')) {
                --$depth;
            } elseif ($depth === 0 && $of($k)) {
                return $k;
            }
        }
        return null;
    }

    /** $from..$to cut at the tokens outside parentheses that $at holds. @return list<array{int,int}> */
    private function parts(int $from, int $to, \Closure $at): array
    {
        for ($parts = []; ($k = $this->outside($from, $to, $at)) !== null; $from = $k + 1) {
            $parts[] = [$from, $k];
        }
        $parts[] = [$from, $to];
        return $parts;
    }

    /** Behind the parenthesis that closes the one at $k. */
    private function behind(int $k): ?int
    {
        for ($depth = 0, $n = count($this->t); $k < $n; ++$k) {
            $depth += (int) $this->op($k, '(') - (int) $this->op($k, ')');
            if ($depth === 0) {
                return $k + 1;
            }
        }
        return null;
    }

    /** The column named at $k, a qualified name's last part, and where it ends. @return ?array{string,int} */
    private function columnAt(int $k): ?array
    {
        if (Sql::identifier($this->t[$k] ?? null) === null) {
            return null;
        }
        while ($this->op($k + 1, '.') && Sql::identifier($this->t[$k + 2] ?? null) !== null) {
            $k += 2;
        }
        $name = self::column(Sql::identifier($this->t[$k]));
        return $name === null ? null : [$name, $k + 1];
    }

    /** The value written at $k or sent for the placeholder there, and where it ends, its cast included. @return ?array{array{int,string},int} */
    private function value(int $k): ?array
    {
        $token = $this->t[$k] ?? null;
        $end = $k + 1;
        if (($literal = Sql::literal($token)) !== null) {
            $value = self::text($literal);
        } elseif (Sql::op($token, '-')) {
            $literal = Sql::literal($this->t[$end++] ?? null);
            if ($literal === null) {
                return null;
            }
            $value = self::text("-$literal");
        } elseif (Sql::op($token, '?')) {
            $value = $this->bound[$this->asked[$k]] ?? self::SOMETHING;
        } elseif (Sql::op($token, ':')) {
            $name = Sql::word($this->t[$end++] ?? null);
            if ($name === null) {
                return null;
            }
            $at = array_search($name, $this->names, true);
            $value = $at === false ? self::SOMETHING : $this->bound[$at] ?? self::SOMETHING;
        } elseif ($token !== null && preg_match('/^\$[0-9]/', $token[1]) && Sql::op($token, $token[1])) {
            // Rust reads no number with an underscore, nor one that is no usize.
            $value = preg_match('/^\$0*([1-9][0-9]{0,17})$/D', $token[1], $m) ? $this->bound[(int) $m[1] - 1] ?? self::SOMETHING
                : self::SOMETHING;
        } elseif (Sql::is($token, 'NULL', 'TRUE', 'FALSE')) {
            $value = [['NULL' => self::EMPTY, 'TRUE' => self::YES, 'FALSE' => self::NO][strtoupper($token[1])], ''];
        } else {
            return null;
        }
        while ($this->op($end, '::')) {
            $end += 2;
            while ($this->op($end, '.')) {
                $end += 2;
            }
            if ($this->op($end, '(') && ($end = $this->behind($end)) === null) {
                return null;
            }
            while ($this->op($end, '[')) {
                for ($n = count($this->t); $end < $n && !$this->op($end, ']'); ++$end);
                if ($end++ === $n) {
                    return null;
                }
            }
        }
        return [$value, $end];
    }

    /** The value that fills $from..$to. @return ?array{int,string} */
    private function whole(int $from, int $to): ?array
    {
        [$value, $end] = $this->value($from) ?? [null, 0];
        return $end === $to ? $value : null;
    }

    /**
     * What all records that the condition $from..$to selects hold: comparisons with a value that `AND` joins, also within
     * parentheses. Of alternatives nothing is certain.
     *
     * @param array<list<array{int,string}>> $out one of these values, by column
     */
    private function conditions(int $from, int $to, array &$out): void
    {
        if ($this->outside($from, $to, fn(int $k): bool => $this->word($k, 'OR', 'XOR') || $this->op($k, '||')) !== null) {
            return;
        }
        foreach ($this->parts($from, $to, fn(int $k): bool => $this->word($k, 'AND') || $this->op($k, '&&')) as [$a, $b]) {
            if ($this->op($a, '(') && $this->behind($a) === $b) {
                $this->conditions($a + 1, $b - 1, $out);
                continue;
            }
            [$column, $k] = $this->columnAt($a) ?? [null, $b];
            if ($k >= $b) {
                continue;
            }
            $values = [];
            if ($this->op($k, '=') || $this->op($k, '<=>')) {
                $values[] = $this->whole($k + 1, $b);
            } elseif ($this->word($k, 'IN') && $this->op($k + 1, '(') && $this->behind($k + 1) === $b) {
                foreach ($this->parts($k + 2, $b - 1, fn(int $k): bool => $this->op($k, ',')) as [$from, $to]) {
                    $values[] = $this->whole($from, $to);
                }
            }
            if ($values && !in_array(null, $values, true) && count($out) < self::MAX_COLUMNS) {
                $out[$column] ??= $values;
            }
        }
    }

    /** What an expression sets a column to; null when it may leave it as it is. @return ?array{int,string} */
    private function expression(int $from, int $to): ?array
    {
        $value = $this->whole($from, $to);
        if ($value !== null) {
            return $value;
        }
        if ($this->word($from, 'COALESCE', 'IFNULL') && $this->op($from + 1, '(') && $this->behind($from + 1) === $to) {
            [$value, $end] = $this->value($from + 2) ?? [null, 0];
            if ($value !== null && $this->op($end, ',')) {
                return $value[0] === self::EMPTY ? null : $value;
            }
        }
        return self::SOMETHING;
    }

    /** What `SET` gives. Of a column assigned twice the first counts, as in a record. */
    private function assigned(int $from, int $to): array
    {
        $out = [];
        foreach (array_slice($this->parts($from, $to, fn(int $k): bool => $this->op($k, ',')), 0, self::MAX_COLUMNS) as [$a, $b]) {
            [$column, $k] = $this->columnAt($a) ?? [null, 0];
            if ($column !== null && $this->op($k, '=') && ($value = $this->expression($k + 1, $b)) !== null) {
                $out[$column] ??= $value;
            }
        }
        return $out;
    }

    /** The records an `INSERT` lists. */
    private function tuples(): array
    {
        [$names, $k] = Sql::insertNames($this->t, $this->mysql) ?? [[], 0];
        $out = [];
        while ($names && count($out) < self::MAX_ROWS && $this->op($k, '(') && ($end = $this->behind($k)) !== null) {
            $given = [];
            foreach ($this->parts($k + 1, $end - 1, fn(int $k): bool => $this->op($k, ',')) as $i => [$a, $b]) {
                if (!isset($names[$i]) || $i === self::MAX_COLUMNS) {
                    break;
                }
                if (($column = self::column($names[$i])) !== null) {
                    $given[$column] ??= $this->expression($a, $b) ?? self::SOMETHING;
                }
            }
            $out[] = $given;
            $k = $end + (int) $this->op($end, ',');
        }
        return $out;
    }

    /** @return ?array{int,string,array,list<array>} the deed, the kind, the conditions, and what it gives each record or all */
    private function read(): ?array
    {
        $end = count($this->t);
        $after = fn(int $from, string ...$words): ?int => $this->outside($from, $end, fn(int $k): bool => $this->word($k, ...$words));
        $did = match (true) {
            $this->word(0, 'SELECT') => self::READ,
            $this->word(0, 'DELETE') => self::DELETED,
            $this->word(0, 'UPDATE') => self::CHANGED,
            $this->word(0, 'INSERT', 'REPLACE') => self::CREATED,
            default => null,
        };
        $kind = match ($did) {
            null => null,
            self::READ, self::DELETED => ($k = $after(1, 'FROM')) === null ? null : Sql::table($this->t, $k + 1, $this->mysql),
            self::CHANGED => Sql::table($this->t, 1, $this->mysql),
            self::CREATED => Sql::table($this->t, 1, $this->mysql, 'INTO'),
        };
        if ($kind === null || !self::named($kind)) {
            return null;
        }
        if ($did === self::CREATED) {
            return [$did, $kind, [], $this->tuples()];
        }
        $conditions = $given = [];
        if (($k = $after(1, 'WHERE')) !== null) {
            $this->conditions($k + 1, $after($k + 1, ...self::ENDS) ?? $end, $conditions);
        }
        if ($did === self::CHANGED && ($k = $after(1, 'SET')) !== null) {
            $given[] = $this->assigned($k + 1, $after($k + 1, 'WHERE', 'FROM', 'RETURNING', 'ORDER', 'LIMIT') ?? $end);
        }
        return [$did, $kind, $conditions, $given];
    }

    /** @return ?array{string,int} the encoded rows and the count of the statement now being read; null when it is left out */
    private function statement(string $statement): ?array
    {
        [$text, $this->mysql, $count, $rows] = ['', false, 0, ''];
        $this->bound = $this->names = [];
        foreach (Wire::fields($statement, PHP_INT_MAX) as [$tag, $type, $value]) {
            if ($tag <= 6 && $type !== ($tag === 2 || $tag === 5 ? 0 : 2)) {
                throw new UnexpectedValueException('Invalid statement');
            }
            match ($tag) {
                1 => $text = self::utf8($value),
                2 => $this->mysql = $value !== 0,
                3 => $this->bound[] = self::cell($value),
                4 => $this->names[] = ltrim(self::utf8($value), ':'),
                5 => $count = $value,
                6 => $rows .= $value,
                default => null,
            };
        }
        $tokens = strlen($text) > self::MAX_SQL ? null : Sql::tokens($text, $this->mysql);
        if ($tokens === null) {
            return null;
        }
        for ($from = 0; Sql::op($tokens[$from] ?? null, '('); ++$from);
        $this->t = [];
        foreach (array_slice($tokens, $from) as $token) {
            // `id=?`: PostgreSQL reads one operator there. Its own that end so are `@?` and, as a driver escapes it, `??`.
            if ($token[0] === Sql::OP && strlen($token[1]) > 1 && str_ends_with($token[1], '?') && $token[1] !== '@?'
                && !str_ends_with($token[1], '??')) {
                array_push($this->t, [Sql::OP, substr($token[1], 0, -1)], [Sql::OP, '?']);
            } else {
                $this->t[] = $token;
            }
        }
        $this->asked = [];
        $asked = 0;
        foreach ($this->t as $token) {
            $this->asked[] = $asked;
            $asked += (int) Sql::op($token, '?');
        }
        return [$rows, $count];
    }

    // Records

    /** Whether it can be the same as another one: what is only something is never known to be. */
    private static function same(array $a, array $b): bool
    {
        return $a[0] !== self::OTHER && $a === $b;
    }

    /**
     * The records the statements read and changed, per deed and kind, and whether anything was left out.
     *
     * @param list<string> $statements
     * @return array{array<string,array{did:int,kind:string,count:int,records:list<array{array,array,bool}>}>,bool} of a record what
     *     it held, what it was given and whether a statement was about it alone
     */
    private function records(array $statements): array
    {
        $groups = [];
        $partial = count($statements) > self::MAX_STATEMENTS;
        // What the request read so far: what a record held before it was changed.
        $known = [];
        foreach (array_slice($statements, 0, self::MAX_STATEMENTS) as $statement) {
            $opened = $this->statement($statement);
            if ($opened === null) {
                $partial = true;
                continue;
            }
            [$rows, $count] = $opened;
            $read = $this->read();
            // A condition that held for nothing changed nothing.
            if ($read === null || ($count === 0 && ($read[0] === self::CHANGED || $read[0] === self::DELETED))) {
                continue;
            }
            [$did, $kind, $conditions, $given] = $read;
            $fixed = array_map(static fn(array $values): array => $values[0],
                array_filter($conditions, static fn(array $values): bool => count($values) === 1));
            // A count above PHP_INT_MAX is negative here.
            $alone = $count === 0 || $count === 1;
            $returned = self::rows($rows);
            $records = [];
            if ($did === self::CREATED) {
                foreach ($given as $n => $of) {
                    $id = isset($returned[$n]['id'], $of['id']) ? null : $returned[$n]['id'] ?? null;
                    $records[] = [$id === null ? [] : ['id' => $id], $of, false];
                }
            } else {
                foreach ($returned as $row) {
                    $records[] = [$row + $fixed, $given[0] ?? [], $alone];
                }
            }
            if (!$records && ($did === self::CHANGED || $did === self::DELETED)) {
                // The records that this request read before and that the condition names.
                $held = [];
                foreach ($known[$kind] ?? [] as $record) {
                    $of = array_intersect_key($conditions, $record);
                    foreach ($of as $column => $values) {
                        if (!array_filter($values, static fn(array $value): bool => self::same($value, $record[$column]))) {
                            continue 2;
                        }
                    }
                    if ($of && count($held) < self::MAX_ROWS) {
                        $held[] = $record;
                    }
                }
                if (!$held && count($conditions['id'] ?? []) > 1) {
                    $held = array_map(static fn(array $id): array => ['id' => $id], array_slice($conditions['id'], 0, self::MAX_ROWS));
                }
                foreach ($held ?: [[]] as $record) {
                    $records[] = [$record + $fixed, $given[0] ?? [], $alone];
                }
            }
            $at = "$did $kind";
            if (!isset($groups[$at])) {
                if (count($groups) === self::MAX_TOUCHED) {
                    $partial = true;
                    continue;
                }
                $groups[$at] = ['did' => $did, 'kind' => $kind, 'count' => 0, 'records' => []];
            }
            // Counts are unsigned and stop at their highest.
            $before = $groups[$at]['count'];
            $sum = $before < 0 || $count < 0 || $before > PHP_INT_MAX - $count ? null : $before + $count;
            $groups[$at]['count'] = $sum ?? self::sum($before, $count);
            foreach ($records as $record) {
                if (count($groups[$at]['records']) === self::MAX_RECORDS) {
                    $partial = true;
                    break;
                }
                // The same record read twice says nothing new.
                if ($did === self::READ) {
                    if (in_array($record, $groups[$at]['records'], true)) {
                        continue;
                    }
                    $known[$kind][] = $record[0];
                }
                $groups[$at]['records'][] = $record;
            }
        }
        return [$groups, $partial];
    }

    /** $a + $b as unsigned integers of 64 bits, at most the highest. */
    private static function sum(int $a, int $b): int
    {
        $low = ($a & 0xffffffff) + ($b & 0xffffffff);
        $high = ($a >> 32 & 0xffffffff) + ($b >> 32 & 0xffffffff) + ($low >> 32);
        return $high >> 32 ? -1 : $high << 32 | ($low & 0xffffffff);
    }

    // What leaves

    private function open(string $kind, string $column): bool
    {
        return !Otlp::secret($column) && !$this->redaction->hides("access.$kind.$column");
    }

    private function short(string $domain, string $value): int
    {
        return unpack('J', hex2bin(substr($this->hash->value($domain, $value), 0, 16)))[1];
    }

    /** @param array<array{int,string}> $who */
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
                    $columns["$side$name"] = [(string) $name, $side, $this->open($kind, (string) $name)];
                }
            }
            $given = $side ? count($columns) : $given;
        }
        $open = [];
        foreach ($columns as [$name, , $shown]) {
            $open[$name] = $shown;
        }
        $places = $codes = [];
        $cells = $ids = $alone = '';
        foreach ($records as $record) {
            foreach ($columns as [$name, $side, $shown]) {
                $value = $record[$side][$name] ?? null;
                $place = 0;
                if ($value !== null) {
                    $at = $shown ? "$side$name $value[0] $value[1]" : '';
                    $code = $at === '' ? Pb::uint(1, $value[0] === self::EMPTY ? self::EMPTY : self::OTHER)
                        : $codes[$at] ??= $this->code($value, $who, "#access.$kind.$name");
                    $place = $places[$code] ?? (count($places) < self::MAX_VALUES ? $places[$code] = count($places) + 1 : 0);
                }
                $cells .= Pb::varint($place);
            }
            $id = $record[0]['id'] ?? $record[1]['id'] ?? null;
            if ($id !== null && $id[1] !== '' && ($open['id'] ?? false)) {
                $of = $this->short("#record.$kind", $id[1]);
            } elseif ($did === self::CREATED) {
                $of = 0;
            } else {
                $all = '';
                foreach ($record[0] as $name => $value) {
                    $all .= ($open[$name] ?? false) ? "$name=$value[1]\0" : "$name\0";
                }
                $of = $this->short("#record.$kind", $all);
            }
            $ids .= pack('P', $of);
            $alone .= chr((int) $record[2]);
        }
        $out = Pb::uint(1, $did) . Pb::str(2, $kind) . Pb::uint(3, $group['count']);
        foreach ($columns as [$name]) {
            $out .= Pb::str(4, $name);
        }
        $out .= Pb::uint(5, $given);
        foreach ($places as $code => $_) {
            $out .= Pb::bytes(6, (string) $code);
        }
        foreach ([7 => $cells, 8 => $ids, 9 => $alone] as $tag => $packed) {
            $out .= $packed === '' ? '' : Pb::bytes($tag, $packed);
        }
        return $out;
    }

    /** What is said of one value that is not hidden. */
    private function code(array $value, array $who, string $domain): string
    {
        [$form, $text] = $value;
        $state = $form === self::WORD || ($form === self::NUMBER && strlen($text) === 1);
        $same = '';
        if ($form === self::KEY || ($form === self::NUMBER && $text !== '0' && $text[0] !== '-')) {
            foreach (array_values($who) as $n => $own) {
                $same .= self::same($own, $value) ? Pb::varint($n) : '';
            }
        }
        return Pb::uint(1, $form) . ($state ? Pb::fixed64(2, $this->short($domain, $text)) : '')
            . ($same === '' ? '' : Pb::bytes(3, $same));
    }
}
