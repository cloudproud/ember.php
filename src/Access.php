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
    private const CLAIMS = 32;
    /** Encoded bytes of the whole message. */
    private const BYTES = 65536;
    /** Bytes of a statement. */
    private const SQL = 65536;
    /** Values bound to a statement; more than the producer looks at. */
    private const BOUND = 1024;
    /** Bytes of a value that can be more than "something" to the producer. */
    private const TEXT = 64;
    /** Stands for every value whose form alone says that it is there. */
    private const SOMETHING = "\u{2026}";
    /** What words, numbers and keys consist of. */
    private const PLAIN = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_.:-';
    /** The statements with records, or those that start with a comment. */
    private const RECORDS = '~^[\s(]*+(?:(?:select|insert|update|delete|replace)\b|--|\#|/\*)~i';
    private const TABLE = '/\b(?:from|into|update)\s+(?:only\s+)?([^\s,;()]+)/i';

    /** @var array<string,bool> whether a name is secret */
    private static $secret = [];

    /** @var array<string,bool> names of tables whose statements are left out, lowercase */
    private $skipped = [];
    /** @var array|null */
    private $person;
    /** @var array<array{string,bool,array,int,array<array>}> text, dialect, bound values, count and rows */
    private $statements = [];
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
        if ($this->closed || ($this->partial && $at >= self::STATEMENTS) || !\preg_match(self::RECORDS, $sql)) {
            return null;
        }
        if ($this->skipped && \preg_match(self::TABLE, $sql, $m)) {
            $table = \strtolower(\strtr($m[1], ['`' => '', '"' => '', '[' => '', ']' => '']));
            $dot = \strrpos($table, '.');
            // An odd number of quotes: the name goes on after a space.
            if (((\strlen($m[1]) - \strlen($table)) & 1) === 0 && (isset($this->skipped[$table])
                || ($dot !== false && isset($this->skipped[\substr($table, $dot + 1)])))) {
                return null;
            }
        }
        if ($at >= self::STATEMENTS || \strlen($sql) > self::SQL) {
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
        $this->statements[] = [$sql, $mysql, $values, \max(0, $count), []];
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
     * @return bool whether another row would count
     */
    public function row(int $at, $row, int $columns = 0): bool
    {
        if (!isset($this->statements[$at]) || \count($this->statements[$at][4]) >= self::ROWS) {
            return false;
        }
        if (\is_object($row)) {
            // Not get_object_vars(), which runs property hooks.
            $row = $row instanceof \PDORow ? [] : (array) $row;
        } elseif (!\is_array($row)) {
            $row = [];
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
        $this->statements[$at][4][] = $row;
        return \count($this->statements[$at][4]) < self::ROWS;
    }

    /** Whether to keep the value until the request ends: no stream, object or long text. */
    private static function light($value): bool
    {
        return \is_string($value) ? !isset($value[self::TEXT]) : $value === null || \is_int($value) || \is_bool($value);
    }

    /** The encoded `Access`, '' when nobody is signed in. Nothing can be added after it. */
    public function encode(): string
    {
        [$person, $statements, $claims, $partial] = [$this->person, $this->statements, $this->claims, $this->partial];
        $this->close();
        $columns = $cells = '';
        foreach ($person ?? [] as $name => $value) {
            if (!\is_string($name) || ($value !== null && !\is_scalar($value)) || self::secret($name)) {
                continue;
            }
            $cell = self::cell($value);
            if ($cell !== self::cell(null) && $cell !== self::cell('') && $cell !== self::cell(self::SOMETHING)) {
                $columns .= Pb::bytes(1, Pb::utf8($name));
                $cells .= $cell;
            }
        }
        if ($columns === '') {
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
        foreach ($statements as $statement) {
            $bytes = self::encoded(...$statement);
            if (\strlen($bytes) > $left) {
                $partial = true;
                continue;
            }
            $left -= \strlen($bytes);
            $out .= $bytes;
        }
        return $out . Pb::uint(4, (int) $partial);
    }

    /** Forgets everything and takes nothing more: a statement can live longer than the request that ran it. */
    public function close(): void
    {
        $this->closed = true;
        $this->person = null;
        $this->statements = $this->claims = [];
        $this->partial = false;
    }

    private static function encoded(string $sql, bool $mysql, array $bound, int $count, array $rows): string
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
        foreach ($rows[0] as $name => $value) {
            if (\is_string($name) && $name !== '' && $name[0] !== "\0") {
                $columns .= Pb::bytes(1, Pb::utf8($name));
                $secret[$name] = self::secret($name);
            }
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
        $size = \strlen($value);
        if ($size > self::TEXT || \strspn($value, self::PLAIN) !== $size) {
            // A producer sees no more in it, and it may be anybody's text.
            [$value, $size] = [self::SOMETHING, \strlen(self::SOMETHING)];
        }
        return $tag . \chr($size + 2) . "\x1a" . \chr($size) . $value;
    }

    /** A secret value: whether it is empty is all that counts. */
    private static function hidden($value): ?string
    {
        return $value === null || $value === '' ? null : self::SOMETHING;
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
