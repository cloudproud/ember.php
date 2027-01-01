<?php

namespace Ember;

use Ember\Protobuf as Pb;

/**
 * What the database gave and changed for one request, and whose record the signed-in person is (`Event.access`;
 * docs/contract.md, "Access"). Collecting keeps references to the rows the service fetched; {@see self::encode()} does the
 * rest once the response is out. The producer on this host turns it into names, forms and keyed hashes: no value leaves it.
 *
 * @internal
 */
final class Access
{
    public const ROWS = 12;

    private const STATEMENTS = 64;
    /** Of those, the reads: what a request changes mostly comes after all it looks up. */
    private const READS = 48;
    private const CLAIMS = 32;
    /** Encoded bytes of the whole message. */
    private const BYTES = 65536;
    /** Bytes of a statement, without its long texts. */
    private const SQL = 65536;
    /** Values bound to a statement; more than the producer looks at. */
    private const BOUND = 1024;
    /** Bytes of a value that can be more than "something" to the producer. */
    private const TEXT = 64;
    /** Stands for every value whose form alone says that it is there. */
    private const SOMETHING = "\u{2026}";
    /**
     * The values that are more than "something" (docs/contract.md, "Access"): a number, a word and a key. The letters of a word are
     * those of ASCII and of Latin-1 but `×` and `÷`, all small or all capital; the name of a class, as in `App\Models\User`, is one too.
     */
    private const FORMS = '/^(?:0|-?[1-9][0-9]{0,17}|(?=.{1,32}$)(?:[a-z]|\xc3[\x9f-\xb6\xb8-\xbf])(?:[0-9a-z_.:-]|\xc3[\x9f-\xb6\xb8-\xbf])*+'
        . '|(?=.{1,32}$)(?:[A-Z]|\xc3[\x80-\x96\x98-\x9e])(?:[0-9A-Z_.:-]|\xc3[\x80-\x96\x98-\x9e])*+'
        . '|(?=(?:[^0-9]*+[0-9]){3})[0-9A-Za-z_-]{16,64}|(?=.{1,64}$)[A-Za-z_][0-9A-Za-z_]*+(?:\\\\[A-Za-z_][0-9A-Za-z_]*+)++)$/D';
    /**
     * The statements with records, the first group being a write, or those that start with a comment. Of one that begins with `WITH` a
     * producer reads no records, but which names it can have given to something secret.
     */
    private const RECORDS = '~^(?:[\s(]++|/\*.*?\*/|(?:--|\#)[^\n]*+\n)*+(?:select|with|(insert|update|delete|replace))\b|^[\s(]*+(?:--|\#|/\*)~is';
    private const TABLE = '/\b(?:from|into|update)\s+(?:only\s+)?([^\s,;()]+)/i';

    /** A longer statement is not even searched for texts. */
    private const SEARCHED = 1048576;
    /**
     * The next long text of a statement: its last two groups are the opening and the closing quote. What can hold a quote is
     * passed over first: comments, quoted names and short texts. Each unit counted in a text is at least one byte of it, so
     * what is replaced has more than TEXT bytes. The search stops at a quote or comment without an end, and leaves a text
     * with `\u` as it is.
     */
    private const LONG = <<<'REGEX'
        ~(?: --[^\n]*+ | (/\*(?:[^*/]++|\*(?!/)|/(?!\*)|(?1))*+\*/) | "[^"]*+" | \$[0-9]++
            | (?:[0-9]++\.[0-9]*+|(?<![0-9A-Za-z_$"\x80-\xff])\.[0-9]++)(?:[eE][+-]?[0-9]++)?+(?!\$)
            | [eE]'(?:[^'\\]|''|\\(?:[0-7]{1,3}|x[0-9A-Fa-f]{0,2}|[^uU])){0,64}+'(?!') | '(?:[^']|''){0,64}+'(?!')
            | (\$(?:[A-Za-z_\x80-\xff][0-9A-Za-z_\x80-\xff]*+)?\$)(?=.{0,64}?\2).*?\2 )(*SKIP)(*FAIL)
        | (?| ([eE]')(?:[^'\\]++|''|\\(?:[0-7]{1,3}|x[0-9A-Fa-f]{0,2}|[^uU]))*+(')
            | (')(?:[^']++|'')*+(')
            | (\$(?:[A-Za-z_\x80-\xff][0-9A-Za-z_\x80-\xff]*+)?\$).*?(\3) )
        | [eE]'(?:[^'\\]++|''|\\.)*+'(*SKIP)(*FAIL)
        | (?: [eE]?' | " | /\* | \$[A-Za-z_\x80-\xff$] | \.[0-9] )(*COMMIT)(*FAIL)
        | [0-9A-Za-z_\x80-\xff][0-9A-Za-z_$\x80-\xff]*+(*SKIP)(*FAIL)~xs
        REGEX;
    /** The same for MySQL and MariaDB. The comments they execute are read as part of the statement. */
    private const LONG_MYSQL = <<<'REGEX'
        ~(?: /\*(?!M?!).*?\*/ | /\*M?! | \#[^\n]*+ | --(?=[ \t\n\f\r]|\z)[^\n]*+ | `[^`]*+`
            | (?<![0-9A-Za-z_$\x80-\xff])[xXbB]'(?:[^']|'')*+'
            | '(?:[^'\\]|''|\\.){0,64}+'(?!') | "(?:[^"\\]|""|\\.){0,64}+"(?!") )(*SKIP)(*FAIL)
        | (?| (')(?:[^'\\]++|''|\\.)*+(') | (")(?:[^"\\]++|""|\\.)*+(") )
        | (?: ['"`] | /\* )(*COMMIT)(*FAIL)~xs
        REGEX;

    /** @var array<string,bool> whether a name is secret */
    private static $secret = [];
    /** @var array<string,string[]> {@see self::properties()} */
    private static $properties = [];

    /** @var array<string,bool> names of tables whose statements are left out, lowercase */
    private $skipped = [];
    /** @var array|null */
    private $person;
    /** @var array<array{string,bool,array,int,array<array>,string[]|null}> text, dialect, bound values, count, rows, and the names of the columns
     *     when the rows have them by position */
    private $statements = [];
    /** @var array<int,true> which of them are writes */
    private $writes = [];
    /** @var array<string,array{string,bool,string}> */
    private $claims = [];
    /** @var bool */
    private $partial = false;
    /** @var bool */
    private $closed = false;

    /** @param string[] $tables whose statements are left out */
    public function __construct(array $tables)
    {
        $this->ignore($tables);
    }

    /** @param string[] $tables whose statements are left out from now on too */
    public function ignore(array $tables): void
    {
        foreach ($tables as $table) {
            if (($table = \strtolower(\trim($table))) !== '') {
                $this->skipped[$table] = true;
            }
        }
    }

    /** The service's own record of whoever is signed in. The last one wins, null forgets. */
    public function person(?array $record): void
    {
        $this->person = $this->closed ? null : $record;
    }

    public function claim(string $name, bool $allowed, string $kind): void
    {
        $key = "$name\0$kind\0$allowed";
        if ($this->closed || isset($this->claims[$key])) {
            return;
        }
        if (\count($this->claims) >= self::CLAIMS) {
            $this->partial = true;
            return;
        }
        $this->claims[$key] = [$name, $allowed, $kind];
    }

    /**
     * A statement that ran.
     *
     * @param array $bound values by position from 0, or by name
     * @return int|null what {@see self::row()} and {@see self::count()} take, null when the statement is left out
     */
    public function statement(string $sql, bool $mysql, array $bound, int $count): ?int
    {
        $at = \count($this->statements);
        if ($this->closed || ($this->partial && $at >= self::STATEMENTS)) {
            return null;
        }
        $counts = \preg_match(self::RECORDS, $sql, $deed);
        if (!$counts) {
            // It can also be too long to tell.
            $this->partial = $this->partial || $counts === false;
            return null;
        }
        $write = isset($deed[1]);
        if ($this->skipped && \preg_match(self::TABLE, $sql, $m)) {
            $table = \strtolower(\strtr($m[1], ['`' => '', '"' => '', '[' => '', ']' => '']));
            $dot = \strrpos($table, '.');
            // An odd number of quotes: the name goes on after a space.
            if (((\strlen($m[1]) - \strlen($table)) & 1) === 0 && (isset($this->skipped[$table])
                || ($dot !== false && isset($this->skipped[\substr($table, $dot + 1)])))) {
                return null;
            }
        }
        if ($at >= self::STATEMENTS || (!$write && $at - \count($this->writes) >= self::READS) || \strlen($sql) > self::SEARCHED) {
            $this->partial = true;
            return null;
        }
        $sql = self::shortened($sql, $mysql);
        if (\strlen($sql) > self::SQL) {
            $this->partial = true;
            return null;
        }
        // A copy without the references of bindParam() and without anything large.
        $values = [];
        foreach ($bound as $name => $value) {
            if (\count($values) === self::BOUND) {
                $this->partial = true;
                break;
            }
            $values[\is_string($name) ? \ltrim($name, ':') : $name] = self::light($value) ? $value : self::SOMETHING;
        }
        $this->statements[] = [$sql, $mysql, $values, \max(0, $count), [], null];
        if ($write) {
            $this->writes[$at] = true;
        }
        return $at;
    }

    /** How many rows the statement gave, as far as known. */
    public function count(int $at, int $count): void
    {
        if (isset($this->statements[$at]) && $count > $this->statements[$at][3]) {
            $this->statements[$at][3] = $count;
        }
    }

    /**
     * A row as the service got it: an array or object with the values under their names. Anything else is no row.
     *
     * @param int $columns how many the statement has. Of two with the same name only one is in the row, and nothing says of
     *     which table, so then the rows are left out. 0 when unknown.
     * @param bool $taken the row lacks the first column of the statement: PDO made it a key or a class, and does not count it in $columns
     * @return bool whether another row would count
     */
    public function row(int $at, $row, int $columns = 0, bool $taken = false): bool
    {
        if (!isset($this->statements[$at]) || \count($this->statements[$at][4]) >= self::ROWS) {
            return false;
        }
        $own = [];
        if (\is_object($row)) {
            $own = $row instanceof \stdClass || $row instanceof \PDORow ? [] : self::properties(\get_class($row));
            // Not get_object_vars(), which runs property hooks.
            $row = $row instanceof \PDORow ? [] : (array) $row;
        } elseif (!\is_array($row)) {
            $row = [];
        }
        if (($own || $taken) && !self::certain($this->statements[$at][0], $row, $own, $taken)) {
            $this->partial = true;
            return false;
        }
        $names = 0;
        foreach ($row as $name => $value) {
            if (\is_string($name) && $name !== '' && $name[0] !== "\0") {
                ++$names;
                if (!self::light($value)) {
                    $row[$name] = self::SOMETHING;
                }
            }
        }
        if ($names === 0 || $names < $columns) {
            $this->partial = $this->partial || $names > 0;
            return false;
        }
        $columns = $this->statements[$at][5];
        if ($columns !== null) {
            // Those before it came by position.
            if (\count(\array_unique($columns)) !== \count($columns)) {
                return true;
            }
            $values = [];
            foreach ($columns as $name) {
                $values[] = $row[$name] ?? null;
            }
            $row = $values;
        }
        $this->statements[$at][4][] = $row;
        return \count($this->statements[$at][4]) < self::ROWS;
    }

    /**
     * A row by position, which has every column also when two have one name.
     *
     * @param string[] $names of the columns
     * @return bool whether another row would count
     */
    public function values(int $at, array $row, array $names): bool
    {
        if (!isset($this->statements[$at]) || \count($this->statements[$at][4]) >= self::ROWS) {
            return false;
        }
        if ($this->statements[$at][4] && $this->statements[$at][5] === null) {
            return $this->row($at, \array_combine($names, $row)); // those before it came by name, so no two are the same
        }
        foreach ($row as $i => $value) {
            if (!self::light($value)) {
                $row[$i] = self::SOMETHING;
            }
        }
        $this->statements[$at][4][] = $row;
        $this->statements[$at][5] = $names;
        return \count($this->statements[$at][4]) < self::ROWS;
    }

    /**
     * Whether a row that is not all that the database gave can be counted on: it has the properties $own of the service's class too, or
     * lacks the first column. A property that is no column is taken out of it. False where one can hide that two columns have one name.
     *
     * @param string[] $own
     */
    private static function certain(string $sql, array &$row, array $own, bool $taken): bool
    {
        $all = \strpos($sql, '*') !== false;
        // Of one table no two columns have the same name.
        $several = \stripos($sql, 'join') !== false || (\preg_match('/\bfrom\b[^,]*+/i', $sql, $m, \PREG_OFFSET_CAPTURE)
            && isset($sql[$m[0][1] + \strlen($m[0][0])]) && !\preg_match('/\b(?:where|group|order|limit)\b/i', $m[0][0]));
        foreach ($own as $name) {
            if (\stripos($sql, $name) === false) {
                if ($all && $several) {
                    return false;
                }
                if (!$all) {
                    unset($row[$name]);
                }
            }
        }
        if (!$taken) {
            return true;
        }
        // The name of the first column, where the statement says it.
        $first = \substr($sql, 0, \strcspn($sql, ','));
        if (\strpos($first, '(') !== false || !\preg_match('/[\s.`"\[]([A-Za-z_\x80-\xff][0-9A-Za-z_$\x80-\xff]*+)[`"\]]?\s*+$/D', $first, $m)) {
            return !$several;
        }
        foreach ($row as $name => $_) {
            if (\strcasecmp((string) $name, $m[1]) === 0) {
                return false;
            }
        }
        return true;
    }

    /** @return string[] the names of the properties that a class of the service gives every row */
    private static function properties(string $class): array
    {
        if (!isset(self::$properties[$class])) {
            self::$properties[$class] = [];
            foreach ((new \ReflectionClass($class))->getProperties(\ReflectionProperty::IS_PUBLIC) as $property) {
                if (!$property->isStatic()) {
                    self::$properties[$class][] = $property->getName();
                }
            }
        }
        return self::$properties[$class];
    }

    /** Whether to keep the value until the request ends: no stream, object or long text. */
    private static function light($value): bool
    {
        return \is_string($value) ? !isset($value[self::TEXT]) : $value === null || \is_int($value) || \is_bool($value);
    }

    /** The encoded `Access`, '' when nobody is signed in. Nothing can be added after it. */
    public function encode(): string
    {
        [$person, $statements, $writes, $claims, $partial] = [$this->person, $this->statements, $this->writes, $this->claims, $this->partial];
        $this->close();
        $columns = $cells = '';
        $known = false;
        $hasId = false;
        foreach ($person ?? [] as $name => $value) {
            if (!\is_string($name) || ($value !== null && !\is_scalar($value)) || self::secret($name)) {
                continue;
            }
            $cell = self::cell($value);
            if ($cell !== self::cell(self::SOMETHING)) {
                $column = Pb::bytes(1, Pb::utf8($name));
                // The producer keeps 32 traits. Relations need the person's id even on a wider row.
                if (!$hasId && \strcasecmp($name, 'id') === 0) {
                    $columns = $column . $columns;
                    $cells = $cell . $cells;
                    $hasId = true;
                } else {
                    $columns .= $column;
                    $cells .= $cell;
                }
                // What is empty says nothing without something that is not.
                $known = $known || ($value !== null && $value !== '');
            }
        }
        if (!$known) {
            return '';
        }
        $out = Pb::bytes(1, $columns . $cells);
        foreach ($claims as [$name, $allowed, $kind]) {
            $out .= Pb::bytes(3, Pb::str(1, $name) . Pb::uint(2, (int) $allowed) . Pb::str(3, $kind));
        }
        // Statements are the bulk; room for `partial` and the length of the whole.
        $left = self::BYTES - 8 - \strlen($out);
        if ($left < 0) {
            return '';
        }
        $fits = [];
        foreach ($writes + $statements as $at => $_) {
            $bytes = self::encoded(...$statements[$at]);
            if (\strlen($bytes) > $left) {
                $partial = true;
                continue;
            }
            $left -= \strlen($bytes);
            $fits[$at] = $bytes;
        }
        \ksort($fits); // in the order in which they ran
        return $out . \implode('', $fits) . Pb::uint(4, (int) $partial);
    }

    /** Forgets everything and takes nothing more: a statement can live longer than the request that ran it. */
    public function close(): void
    {
        $this->closed = true;
        $this->person = null;
        $this->statements = $this->writes = $this->claims = [];
        $this->partial = false;
    }

    /** A statement with `…` for each long text: a producer sees no more in it. What cannot be followed for certain stays. */
    private static function shortened(string $sql, bool $mysql): string
    {
        if (\strlen($sql) <= self::TEXT) {
            return $sql;
        }
        return ($mysql ? \preg_replace(self::LONG_MYSQL, '$1' . self::SOMETHING . '$2', $sql)
            : \preg_replace(self::LONG, '$3' . self::SOMETHING . '$4', $sql)) ?? $sql;
    }

    private static function encoded(string $sql, bool $mysql, array $bound, int $count, array $rows, ?array $labels): string
    {
        $out = Pb::str(1, $sql) . Pb::uint(2, (int) $mysql);
        $names = $cells = '';
        \ksort($bound);
        foreach ($bound as $name => $value) {
            if (\is_string($name)) {
                $names .= Pb::bytes(4, Pb::utf8($name));
                $value = self::secret($name) ? self::hidden($value) : $value;
            }
            $cells .= self::cell($value, "\x1a");
        }
        $out .= $cells . $names . Pb::uint(5, $count);
        if (!$rows) {
            return Pb::bytes(2, $out);
        }
        $columns = '';
        $secret = [];
        if ($labels === null) {
            foreach ($rows[0] as $name => $value) {
                if (\is_string($name) && $name !== '' && $name[0] !== "\0") {
                    $columns .= Pb::bytes(1, Pb::utf8($name));
                    $secret[$name] = self::secret($name);
                }
            }
        }
        foreach ($labels ?? [] as $i => $name) {
            $columns .= Pb::bytes(1, Pb::utf8($name));
            $secret[$i] = self::secret($name);
        }
        $cells = '';
        foreach ($rows as $row) {
            foreach ($secret as $name => $is) {
                $value = $row[$name] ?? null;
                $cells .= self::cell($is ? self::hidden($value) : $value);
            }
        }
        return Pb::bytes(2, $out . Pb::bytes(6, $columns . $cells));
    }

    /** One value as a `Cell` in the field whose tag is $tag: a list of small messages, so without {@see Pb::bytes()}. */
    private static function cell($value, string $tag = "\x12"): string
    {
        if ($value === null) {
            return $tag . "\0";
        }
        if (\is_bool($value)) {
            return $tag . ($value ? "\x02\x08\x01" : "\x02\x08\x00");
        }
        $value = \is_int($value) || \is_string($value) ? (string) $value : self::SOMETHING;
        if ($value !== '' && !\preg_match(self::FORMS, $value)) {
            // A producer sees no more in it, and it may be anybody's text, an amount or a time.
            $value = self::SOMETHING;
        }
        $size = \strlen($value);
        return $tag . \chr($size + 2) . "\x1a" . \chr($size) . $value;
    }

    /** A secret value: whether it is empty is all that counts, and SQL tells an empty text from NULL. */
    private static function hidden($value): ?string
    {
        return $value === null || $value === '' ? $value : self::SOMETHING;
    }

    private static function secret(string $name): bool
    {
        if (!isset(self::$secret[$name])) {
            if (\count(self::$secret) >= 1024) {
                self::$secret = [];
            }
            self::$secret[$name] = Otlp::secret($name);
        }
        return self::$secret[$name];
    }
}
