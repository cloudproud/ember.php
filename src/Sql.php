<?php

declare(strict_types=1);

namespace Ember;

/** SQL structure for database client spans. The pure PHP worker uses the same lexer for redaction. */
class Sql
{
    protected const KEYWORD = 0;
    protected const WORD = 1;
    protected const IDENT = 2;
    protected const VARIABLE = 3;
    protected const LITERAL = 4;
    protected const OP = 5;

    private const DIGITS = '0123456789';
    private const SPACE = " \t\n\f\r";
    private const OPERATORS = ['<=>', '->>', '<=', '>=', '<>', '!=', ':=', '||', '&&', '<<', '>>', '->'];
    protected const MODIFIERS = [['ONLY'], ['LOW_PRIORITY', 'DELAYED', 'HIGH_PRIORITY', 'QUICK', 'IGNORE']];
    // Reserved words, which are no column names: PostgreSQL's, then MariaDB's.
    private const RESERVED = [
        ' ' . 'ALL ANALYSE ANALYZE AND ANY ARRAY AS ASC ASYMMETRIC AUTHORIZATION BINARY BOTH CASE CAST CHECK COLLATE '
            . 'COLLATION COLUMN CONCURRENTLY CONSTRAINT CREATE CROSS CURRENT_CATALOG CURRENT_DATE CURRENT_ROLE '
            . 'CURRENT_SCHEMA CURRENT_TIME CURRENT_TIMESTAMP CURRENT_USER DEFAULT DEFERRABLE DESC DISTINCT DO ELSE END '
            . 'EXCEPT FALSE FETCH FOR FOREIGN FREEZE FROM FULL GRANT GROUP HAVING ILIKE IN INITIALLY INNER INTERSECT '
            . 'INTO IS ISNULL JOIN LATERAL LEADING LEFT LIKE LIMIT LOCALTIME LOCALTIMESTAMP NATURAL NOT NOTNULL NULL '
            . 'OFFSET ON ONLY OR ORDER OUTER OVERLAPS PLACING PRIMARY REFERENCES RETURNING RIGHT SELECT SESSION_USER '
            . 'SIMILAR SOME SYMMETRIC SYSTEM_USER TABLE TABLESAMPLE THEN TO TRAILING TRUE UNION UNIQUE USER USING '
            . 'VARIADIC VERBOSE WHEN WHERE WINDOW WITH' . ' ',
        ' ' . 'ACCESSIBLE ADD ALL ALTER ANALYZE AND AS ASC ASENSITIVE BEFORE BETWEEN BIGINT BINARY BLOB BOTH BY CALL '
            . 'CASCADE CASE CHANGE CHAR CHARACTER CHECK COLLATE COLUMN CONDITION CONSTRAINT CONTINUE CONVERT CREATE '
            . 'CROSS CURRENT_DATE CURRENT_ROLE CURRENT_TIME CURRENT_TIMESTAMP CURRENT_USER CURSOR DATABASE DATABASES '
            . 'DAY_HOUR DAY_MICROSECOND DAY_MINUTE DAY_SECOND DEC DECIMAL DECLARE DEFAULT DELAYED DELETE DESC DESCRIBE '
            . 'DETERMINISTIC DISTINCT DISTINCTROW DIV DOUBLE DROP DUAL EACH ELSE ELSEIF ENCLOSED ESCAPED EXCEPT EXISTS '
            . 'EXIT EXPLAIN FALSE FETCH FLOAT FLOAT4 FLOAT8 FOR FORCE FOREIGN FROM FULLTEXT GRANT GROUP HAVING '
            . 'HIGH_PRIORITY HOUR_MICROSECOND HOUR_MINUTE HOUR_SECOND IF IGNORE IN INDEX INFILE INNER INOUT '
            . 'INSENSITIVE INSERT INT INT1 INT2 INT3 INT4 INT8 INTEGER INTERSECT INTERVAL INTO IS ITERATE JOIN KEY '
            . 'KEYS KILL LEADING LEAVE LEFT LIKE LIMIT LINEAR LINES LOAD LOCALTIME LOCALTIMESTAMP LOCK LONG LONGBLOB '
            . 'LONGTEXT LOOP LOW_PRIORITY MATCH MAXVALUE MEDIUMBLOB MEDIUMINT MEDIUMTEXT MIDDLEINT MINUTE_MICROSECOND '
            . 'MINUTE_SECOND MOD MODIFIES NATURAL NOT NO_WRITE_TO_BINLOG NULL NUMERIC OFFSET ON OPTIMIZE OPTION '
            . 'OPTIONALLY OR ORDER OUT OUTER OUTFILE OVER PARTITION PRECISION PRIMARY PROCEDURE PURGE RANGE READ READS '
            . 'READ_WRITE REAL RECURSIVE REFERENCES REGEXP RELEASE RENAME REPEAT REPLACE REQUIRE RESIGNAL RESTRICT '
            . 'RETURN RETURNING REVOKE RIGHT RLIKE ROWS SCHEMA SCHEMAS SECOND_MICROSECOND SELECT SENSITIVE SEPARATOR '
            . 'SET SHOW SIGNAL SMALLINT SPATIAL SPECIFIC SQL SQLEXCEPTION SQLSTATE SQLWARNING SQL_BIG_RESULT '
            . 'SQL_CALC_FOUND_ROWS SQL_SMALL_RESULT SSL STARTING STRAIGHT_JOIN TABLE TERMINATED THEN TINYBLOB TINYINT '
            . 'TINYTEXT TO TRAILING TRIGGER TRUE UNDO UNION UNIQUE UNLOCK UNSIGNED UPDATE USAGE USE USING UTC_DATE '
            . 'UTC_TIME UTC_TIMESTAMP VALUES VARBINARY VARCHAR VARCHARACTER VARYING WHEN WHERE WHILE WINDOW WITH WRITE '
            . 'XOR YEAR_MONTH ZEROFILL' . ' ',
    ];

    private int $length;
    protected string $sql;
    protected bool $mysql;
    protected int $at = 0;
    /** Where the last token, or an unterminated one, starts. */
    protected int $start = 0;
    protected bool $complete = true;
    /** Inside one of MariaDB's executable comments. */
    private bool $exec = false;
    /** The previous token was a name, so `.5` after it is a qualifier. */
    private bool $afterName = false;

    protected function __construct(
        #[\SensitiveParameter]
        string $sql, bool $mysql)
    {
        $this->sql = $sql;
        $this->mysql = $mysql;
        $this->length = strlen($sql);
    }

    /** @return array<string,string> The recognized operation and, for complete SQL, its normalized template. */
    public static function attributes(
        #[\SensitiveParameter]
        string $sql, string $system): array
    {
        if (!in_array($system, ['mysql', 'mariadb', 'postgresql'], true)) {
            return [];
        }
        $verbs = 'SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|CREATE|ALTER|DROP|TRUNCATE|CALL|WITH|BEGIN|COMMIT|ROLLBACK|EXPLAIN';
        $complete = strlen($sql) <= 8192 && preg_match('//u', $sql) && strpos($sql, "\0") === false;
        $lexer = new self($complete ? $sql : substr($sql, 0, 64), $system !== 'postgresql');
        $attributes = [];
        $template = '';
        $previous = '';
        while (($token = $lexer->next()) !== null) {
            [$type, $text] = $token;
            if (!$attributes && $token !== [self::OP, '(']) {
                if ($type > self::WORD || !preg_match("/^($verbs)$/iD", $text)) {
                    return [];
                }
                $attributes['db.operation.name'] = strtoupper($text);
                if (!$complete) {
                    return $attributes;
                }
            }
            if ($type === self::LITERAL) {
                $text = '?';
            } elseif ($type === self::KEYWORD) {
                $text = strtoupper($text);
            }
            if (!in_array($previous, ['', '(', '.', '::'], true) && !in_array($text, ['(', ')', ',', '.', '::'], true)) {
                $template .= ' ';
            }
            $template .= $text;
            $previous = $text;
        }
        if ($attributes && $lexer->complete && strlen($template) + strlen($attributes['db.operation.name']) < 8192) {
            $attributes['db.query.template'] = $template;
        }
        return $attributes;
    }

    // Tokens

    private function byte(int $at): string
    {
        return $this->sql[$at] ?? "\0";
    }

    private function digit(int $at): bool
    {
        return strpos(self::DIGITS, $this->byte($at)) !== false;
    }

    /** @return ?array{int,string} */
    protected function next(): ?array
    {
        $token = $this->token();
        $this->afterName = $token !== null && $token[0] <= self::IDENT;
        return $token;
    }

    /** Ends lexing inside a string, quoted identifier or comment. */
    private function unterminated(): ?array
    {
        $this->complete = false;
        $this->at = $this->length;
        return null;
    }

    /** The end of the digits at $at; PostgreSQL also takes an underscore between two digits. */
    private function digits(int $at): int
    {
        for ($start = $at; ; ++$at) {
            $at += strspn($this->sql, self::DIGITS, $at);
            if ($this->mysql || $at === $start || $this->byte($at) !== '_' || !$this->digit($at + 1)) {
                return $at;
            }
        }
    }

    private function quotedEnd(int $start, string $quote, bool $escapes): ?int
    {
        for ($at = $start + 1; ; $at += 2) {
            $at += strcspn($this->sql, $escapes ? $quote . '\\' : $quote, $at);
            if ($at >= $this->length) {
                return null;
            }
            if ($this->sql[$at] === $quote && $this->byte($at + 1) !== $quote) {
                return $at;
            }
        }
    }

    private function quotedIdentifier(int $start, string $quote): ?array
    {
        $end = $this->quotedEnd($start, $quote, false);
        if ($end === null) {
            return $this->unterminated();
        }
        $this->at = $end + 1;
        return [self::IDENT, str_replace($quote . $quote, $quote, substr($this->sql, $start + 1, $end - $start - 1))];
    }

    /** A string, hex or bit literal at $at: false when there is none, null when it does not end. */
    private function quotedLiteral(int $at)
    {
        $c = $this->byte($at);
        $next = $this->byte($at + 1);
        $open = $at;
        $quote = "'";
        $prefixed = false;
        if ($c === "'" || ($this->mysql && $c === '"')) {
            $quote = $c;
            $escapes = $this->mysql;
        } elseif ($next === "'" && strpos('xXbB', $c) !== false) {
            [$open, $escapes, $prefixed] = [$at + 1, false, true];
        } elseif (!$this->mysql && $next === "'" && ($c === 'e' || $c === 'E')) {
            [$open, $escapes] = [$at + 1, true];
        } elseif (!$this->mysql && ($c === 'u' || $c === 'U') && $next === '&' && $this->byte($at + 2) === "'") {
            [$open, $escapes] = [$at + 2, false];
        } else {
            return false;
        }
        $end = $this->quotedEnd($open, $quote, $escapes);
        if ($end === null) {
            return $this->unterminated();
        }
        $this->at = $end + 1;
        if ($prefixed) {
            return [self::LITERAL, substr($this->sql, $at, $end + 1 - $at)];
        }
        return $this->stringLiteral($open, $end, $quote, $escapes);
    }

    /** Only the redaction worker needs to decode the contents of a string. */
    protected function stringLiteral(int $open, int $end, string $quote, bool $escapes): array
    {
        return [self::LITERAL, '?'];
    }

    private function wordEnd(int $at): int
    {
        preg_match('/\G[0-9A-Za-z_$\x80-\xff]*+/', $this->sql, $m, 0, $at);
        return $at + strlen($m[0]);
    }

    /** A number, a prefixed literal or identifier, a literal behind an introducer, or a word. */
    private function word(int $start): ?array
    {
        $end = $this->wordEnd($start);
        $run = substr($this->sql, $start, $end - $start);
        if (($run === 'N' || $run === 'n') && $this->byte($end) === "'") {
            return $this->quotedLiteral($end) ?: null;
        }
        if (!$this->mysql && ($run === 'U' || $run === 'u') && $this->byte($end) === '&' && $this->byte($end + 1) === '"') {
            return $this->quotedIdentifier($end + 1, '"');
        }
        if ($this->mysql && strlen($run) > 1 && $run[0] === '_') {
            $at = $end + strspn($this->sql, self::SPACE, $end);
            $literal = $this->quotedLiteral($at);
            if ($literal !== false) {
                return $literal;
            }
            if ($this->byte($at) === '0' && strpos('xb', $this->byte($at + 1)) !== false && ($literal = $this->number($at))) {
                return $literal;
            }
        }
        if (strpos(self::DIGITS, $run[0]) !== false && ($literal = $this->number($start))) {
            return $literal;
        }
        $this->at = $end;
        $upper = strtr($run, 'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
        return [strpos(self::RESERVED[(int) $this->mysql], " $upper ") !== false ? self::KEYWORD : self::WORD, $run];
    }

    /** Null when the word at $start is an identifier that starts with digits. */
    private function number(int $start): ?array
    {
        $run = $this->wordEnd($start);
        $radix = $this->mysql ? '/^0(?:x[0-9A-Fa-f]+|b[01]+)$/D' : '/^0(?:[xX][0-9A-Fa-f_]+|[bB][01_]+|[oO][0-7_]+)$/D';
        if (preg_match($radix, substr($this->sql, $start, $run - $start))) {
            $end = $run;
        } else {
            $end = $this->digits($start);
            if ($end === $run && $this->byte($end) === '.') {
                $end = $this->digits($end + 1);
            }
            $end = $this->exponent($end);
            if ($end < $run) {
                return null;
            }
        }
        $this->at = $end;
        return [self::LITERAL, substr($this->sql, $start, $end - $start)];
    }

    private function exponent(int $at): int
    {
        if ($this->byte($at) !== 'e' && $this->byte($at) !== 'E') {
            return $at;
        }
        $digits = $at + ($this->byte($at + 1) === '+' || $this->byte($at + 1) === '-' ? 2 : 1);
        return $this->digit($digits) ? $this->digits($digits) : $at;
    }

    /** The end of a PostgreSQL comment, which nests. */
    private function nestedCommentEnd(int $start): ?int
    {
        for ($depth = 0, $at = $start; $at + 1 < $this->length;) {
            $at += strcspn($this->sql, '/*', $at);
            $two = substr($this->sql, $at, 2);
            if ($two === '/*') {
                ++$depth;
                $at += 2;
            } elseif ($two === '*/') {
                $at += 2;
                if (--$depth === 0) {
                    return $at;
                }
            } else {
                ++$at;
            }
        }
        return null;
    }

    /** PostgreSQL at a `$`: a placeholder, a dollar-quoted string, or the operator `$`. */
    private function dollar(int $at): ?array
    {
        if ($this->digit($at + 1)) {
            $this->at = $this->digits($at + 1);
            return [self::OP, substr($this->sql, $at, $this->at - $at)];
        }
        if (!preg_match('/\G\$(?:[A-Za-z_\x80-\xff][0-9A-Za-z_\x80-\xff]*+)?\$/', $this->sql, $m, 0, $at)) {
            $this->at = $at + 1;
            return [self::OP, '$'];
        }
        $open = $at + strlen($m[0]);
        $close = strpos($this->sql, $m[0], $open);
        if ($close === false) {
            return $this->unterminated();
        }
        $this->at = $close + strlen($m[0]);
        return [self::LITERAL, substr($this->sql, $open, $close - $open)];
    }

    /** The length of the operator at $at; PostgreSQL's has at most 63 bytes, and ends before a comment and mostly before a sign. */
    private function operator(int $at): int
    {
        if ($this->mysql) {
            foreach (self::OPERATORS as $operator) {
                if (substr_compare($this->sql, $operator, $at, strlen($operator)) === 0) {
                    return strlen($operator);
                }
            }
            return 1;
        }
        if (substr_compare($this->sql, '::', $at, 2) === 0) {
            return 2;
        }
        $run = substr($this->sql, $at, strspn($this->sql, '+-*/<>=~!@#%^&|`?', $at, 65)); // and whether a comment ends 63
        if (preg_match('~^.+?(?=--|/\*)~s', $run, $m)) {
            $run = $m[0];
        }
        if (strlen($run) > 63) {
            return 1;
        }
        if (strlen($run) > 1 && strcspn($run, '~!@#%^&|`?') === strlen($run)) {
            return max(1, strlen(rtrim($run, '+-')));
        }
        return max(1, strlen($run));
    }

    private function token(): ?array
    {
        while (true) {
            $this->at += strspn($this->sql, self::SPACE, $this->at);
            if ($this->at >= $this->length) {
                $this->complete = $this->complete && !$this->exec;
                return null;
            }
            $at = $this->start = $this->at;
            $c = $this->sql[$at];
            $next = $this->byte($at + 1);
            if ($this->mysql ? $c === '#' || ($c === '-' && $next === '-'
                && ($at + 2 === $this->length || strpos(self::SPACE, $this->byte($at + 2)) !== false)) : $c === '-' && $next === '-') {
                $end = strpos($this->sql, "\n", $at);
                $this->at = $end === false ? $this->length : $end + 1;
                continue;
            }
            if ($c === '/' && $next === '*') {
                if ($this->mysql && preg_match('~\G/\*M?!~', $this->sql, $m, 0, $at)) {
                    $this->exec = true;
                    $this->at = $this->digits($at + strlen($m[0]));
                    continue;
                }
                if ($this->mysql) {
                    $end = strpos($this->sql, '*/', $at + 2);
                    $end = $end === false ? null : $end + 2;
                } else {
                    $end = $this->nestedCommentEnd($at);
                }
                if ($end === null) {
                    return $this->unterminated();
                }
                $this->at = $end;
                continue;
            }
            if ($this->exec && $c === '*' && $next === '/') {
                $this->exec = false;
                $this->at = $at + 2;
                continue;
            }
            if ($c === ($this->mysql ? '`' : '"')) {
                return $this->quotedIdentifier($at, $c);
            }
            $literal = $this->quotedLiteral($at);
            if ($literal !== false) {
                return $literal;
            }
            if ($c === '.' && strpos(self::DIGITS, $next) !== false && !$this->afterName) {
                $this->at = $this->exponent($this->digits($at + 1));
                return [self::LITERAL, substr($this->sql, $at, $this->at - $at)];
            }
            if (!$this->mysql && $c === '$') {
                return $this->dollar($at);
            }
            if ($this->wordEnd($at) > $at) {
                return $this->word($at);
            }
            if ($c === '@' && $this->mysql) {
                $name = $at + ($next === '@' ? 2 : 1);
                $end = $this->wordEnd($name);
                if ($end > $name) {
                    $this->at = $end;
                    return [self::VARIABLE, substr($this->sql, $at, $end - $at)];
                }
            }
            $this->at = $at + $this->operator($at);
            return [self::OP, substr($this->sql, $at, $this->at - $at)];
        }
    }
}
