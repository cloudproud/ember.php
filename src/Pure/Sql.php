<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Otlp;

/**
 * detect::sql's mask for the statements in span attributes: which literals of a statement hold a secret, by the column
 * they are bound to and by what the statement says about them. Function by function as in Rust.
 *
 * @internal
 */
final class Sql
{
    // What becomes of a literal or a comment. NESTED: only what a statement inside it names. SCRUB: the secrets inside it.
    public const KEEP = 0;
    public const REDACT = 1;
    public const NESTED = 2;
    public const SCRUB = 3;
    /** A statement inside a statement's literal is masked too, this deep. */
    private const MAX_NESTED = 4;
    private const MAX_INSERT_TUPLES = 32;

    private const KEYWORD = 0;
    private const WORD = 1;
    private const IDENT = 2;
    private const VARIABLE = 3;
    private const LITERAL = 4;
    private const OP = 5;

    private const DIGITS = '0123456789';
    private const SPACE = " \t\n\f\r";
    private const OPERATORS = ['<=>', '->>', '<=', '>=', '<>', '!=', ':=', '||', '&&', '<<', '>>', '->'];
    private const MODIFIERS = [['ONLY'], ['LOW_PRIORITY', 'DELAYED', 'HIGH_PRIORITY', 'QUICK', 'IGNORE']];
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

    private readonly int $length;
    private int $at = 0;
    /** Where the last token, or an unterminated one, starts. */
    private int $start = 0;
    private bool $complete = true;
    /** Inside one of MariaDB's executable comments. */
    private bool $exec = false;
    /** The previous token was a name, so `.5` after it is a qualifier. */
    private bool $afterName = false;

    private function __construct(#[\SensitiveParameter] private readonly string $sql, private readonly bool $mysql)
    {
        $this->length = strlen($sql);
    }

    /**
     * $sql with the literals $judge picks replaced; the same bytes when it picks none. $judge gets the name of a
     * literal's column, or `$N`, and whether the statement itself calls the literal a secret.
     *
     * @param \Closure(string,bool):int $judge
     */
    public static function mask(#[\SensitiveParameter] string $sql, bool $mysql, int $comments, \Closure $judge,
        int $depth = 0): string
    {
        $lexer = new self($sql, $mysql);
        $tokens = $spans = [];
        while (($token = $lexer->next()) !== null) {
            $tokens[] = $token;
            $spans[] = [$lexer->start, $lexer->at];
        }
        $n = strlen($sql);
        $cut = !$lexer->complete && $lexer->start < $n && (!$spans || end($spans)[1] <= $lexer->start);
        if ($cut) {
            $tokens[] = [self::LITERAL, ''];
            $spans[] = [$lexer->start, $n];
        }
        $secret = self::named($tokens, $mysql);
        $columns = self::columns($tokens, $mysql);
        $out = '';
        $copied = $unbound = $end = 0;
        $put = static function (int $from, int $to, string $text) use ($sql, &$out, &$copied): void {
            $out .= substr($sql, $copied, $from - $copied) . $text;
            $copied = $to;
        };
        foreach ($tokens as $k => [$type, $text]) {
            [$from, $to] = $spans[$k];
            self::comment($sql, $end, $from, $comments, $put);
            $end = $to;
            if ($type !== self::LITERAL) {
                continue;
            }
            $mask = $judge($columns[$k] ?? '$' . ++$unbound, $secret[$k]);
            if ($mask === self::REDACT) {
                $put($from, $to, "'" . Redaction::REDACTED . "'");
            } elseif ($mask !== self::KEEP && $cut && $to === $n) {
                // Up to its opening quote as written; the rest has no end to decode it by.
                $raw = substr($sql, $from);
                $open = strcspn($raw, "'\"");
                $open = $open <= 2 && $open < strlen($raw) ? $open + 1 : 0;
                $text = str_replace("''", "'", substr($raw, $open));
                $new = self::inside($text, $mysql, $mask, $judge, $depth);
                if ($new !== $text) {
                    $put($from + $open, $n, str_replace("'", "''", $new));
                }
            } elseif ($mask !== self::KEEP) {
                $new = self::inside($text, $mysql, $mask, $judge, $depth);
                if ($new !== $text) {
                    $put($from, $to, "'" . self::escape($new, $mysql) . "'");
                }
            }
        }
        self::comment($sql, $end, $n, $comments, $put);
        return $out . substr($sql, $copied);
    }

    /** The text between two tokens: whitespace and comments. */
    private static function comment(#[\SensitiveParameter] string $sql, int $from, int $to, int $mask, \Closure $put): void
    {
        $text = substr($sql, $from, $to - $from);
        if ($mask === self::REDACT && preg_match('/[0-9A-Za-z\x80-\xff]/', $text)) {
            $put($from, $to, ' ');
        } elseif ($mask === self::SCRUB && ($new = Scrub::text($text)) !== $text) {
            $put($from, $to, $new);
        }
    }

    /** A literal's text without what it names, as a statement of its own and for SCRUB as a value. */
    private static function inside(#[\SensitiveParameter] string $text, bool $mysql, int $mask, \Closure $judge,
        int $depth): string
    {
        // First as a statement: scrubbing takes away the names and calls that say which literals are secret. Its
        // unnamed literals are not fields, so no rule can mean them.
        if ($depth < self::MAX_NESTED && str_contains($text, "'")
            && !preg_match('/^[' . Redaction::SPACE . ']*[{[]/u', $text)) {
            $text = self::mask($text, $mysql, self::KEEP, static fn(string $name, bool $secret): int
                => str_starts_with($name, '$') && !$secret ? $mask : $judge($name, $secret), $depth + 1);
        }
        return $mask === self::SCRUB ? Scrub::text($text) : $text;
    }

    private static function escape(#[\SensitiveParameter] string $text, bool $mysql): string
    {
        $text = str_replace("'", "''", $text);
        return $mysql ? str_replace('\\', '\\\\', $text) : $text;
    }

    // Tokens

    private function byte(int $at): string
    {
        return $this->sql[$at] ?? "\0";
    }

    private function digit(int $at): bool
    {
        return ctype_digit($this->byte($at));
    }

    /** @return ?array{int,string} */
    private function next(): ?array
    {
        $token = $this->token();
        $this->afterName = $token !== null && $token[0] <= self::IDENT;
        return $token;
    }

    /** Ends lexing inside a string, quoted identifier or comment. */
    private function unterminated(): null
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
    private function quotedLiteral(int $at): array|null|false
    {
        $c = $this->byte($at);
        $next = $this->byte($at + 1);
        $open = $at;
        $quote = "'";
        $prefixed = false;
        if ($c === "'" || ($this->mysql && $c === '"')) {
            $quote = $c;
            $escapes = $this->mysql;
        } elseif ($next === "'" && str_contains('xXbB', $c)) {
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
        $text = substr($this->sql, $open + 1, $end - $open - 1);
        return [self::LITERAL, $escapes ? self::unescape($text, $quote, $this->mysql)
            : str_replace($quote . $quote, $quote, $text)];
    }

    /** A string's content as the server reads its backslash escapes and doubled quotes. */
    private static function unescape(#[\SensitiveParameter] string $text, string $quote, bool $mysql): string
    {
        if (strcspn($text, $quote . '\\') === strlen($text)) {
            return $text;
        }
        if ($mysql) {
            return preg_replace_callback("/\\\\(.?)|$quote$quote/su", static fn(array $m): string => match ($m[1] ?? null) {
                null => $quote,
                '' => '\\',
                'n' => "\n",
                't' => "\t",
                'r' => "\r",
                '0' => "\0",
                'b' => "\x08",
                'Z' => "\x1a",
                '%', '_' => $m[0],
                default => $m[1],
            }, $text) ?? $text;
        }
        $code = '[0-7]{1,3}|x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}';
        return preg_replace_callback("/\\\\($code|.?)|''?/su", static function (array $m): string {
            $e = $m[1] ?? null;
            if ($e === null) {
                return "'";
            }
            if ($e !== '' && $e[0] >= '0' && $e[0] <= '7') {
                return mb_chr(octdec($e) & 255, 'UTF-8');
            }
            if (strlen($e) > 1 && str_contains('xuU', $e[0])) {
                return (string) mb_chr(hexdec(substr($e, 1)), 'UTF-8'); // none for an invalid code point
            }
            return match ($e) {
                '' => '\\',
                'b' => "\x08",
                'f' => "\f",
                'n' => "\n",
                'r' => "\r",
                't' => "\t",
                default => $e,
            };
        }, $text) ?? $text;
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
            if ($this->byte($at) === '0' && str_contains('xb', $this->byte($at + 1)) && ($literal = $this->number($at))) {
                return $literal;
            }
        }
        if (ctype_digit($run[0]) && ($literal = $this->number($start))) {
            return $literal;
        }
        $this->at = $end;
        $upper = strtr($run, 'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
        return [str_contains(self::RESERVED[(int) $this->mysql], " $upper ") ? self::KEYWORD : self::WORD, $run];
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

    /** The length of the operator at $at; PostgreSQL's end before a comment and mostly before a sign. */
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
        $run = substr($this->sql, $at, strspn($this->sql, '+-*/<>=~!@#%^&|`?', $at));
        if (preg_match('~^.+?(?=--|/\*)~s', $run, $m)) {
            $run = $m[0];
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
                && ($at + 2 === $this->length || str_contains(self::SPACE, $this->byte($at + 2)))) : $c === '-' && $next === '-') {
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
            if ($c === '.' && ctype_digit($next) && !$this->afterName) {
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

    // What the statement says. $t is its tokens; positions outside it match nothing.

    private static function op(?array $token, string $op): bool
    {
        return $token !== null && $token[0] === self::OP && $token[1] === $op;
    }

    private static function is(?array $token, string ...$words): bool
    {
        return $token !== null && $token[0] <= self::WORD && in_array(strtoupper($token[1]), $words, true);
    }

    /** An identifier: a quoted one, or a bare word that is not reserved. */
    private static function name(?array $token): ?string
    {
        return $token !== null && ($token[0] === self::WORD || $token[0] === self::IDENT)
            ? mb_strtolower($token[1], 'UTF-8') : null;
    }

    private static function secret(?array $token): bool
    {
        return $token !== null && $token[0] <= self::VARIABLE && Otlp::secret($token[1]);
    }

    private static function comparison(?array $token): bool
    {
        return $token !== null && ($token[0] === self::OP
            ? in_array($token[1], ['=', '<=>', '<>', '!=', '<', '<=', '>', '>='], true)
            : self::is($token, 'LIKE', 'ILIKE', 'REGEXP', 'RLIKE'));
    }

    /** `PASSWORD '…'`, `IDENTIFIED BY '…'`, `IDENTIFIED VIA plugin USING '…'`, `SET PASSWORD FOR user = '…'` */
    private static function introduced(array $t, int $k): bool
    {
        $last = $t[$k - 1] ?? null;
        return self::secret($last)
            || (self::is($last, 'BY', 'USING', 'AS') && (self::is($t[$k - 2] ?? null, 'IDENTIFIED')
                || (self::is($t[$k - 4] ?? null, 'IDENTIFIED') && self::is($t[$k - 3], 'WITH', 'VIA'))))
            || (self::op($last, '=') && self::is($t[0], 'SET') && self::is($t[1] ?? null, 'PASSWORD'));
    }

    /** `password = …`, `SET app.token TO …`, `config->>'password' = …` */
    private static function assigned(array $t, int $k): bool
    {
        $by = $t[$k - 1] ?? null;
        $to = $t[$k - 2] ?? null;
        if ($to === null || !(self::comparison($by) || self::op($by, ':=') || self::is($by, 'TO'))) {
            return false;
        }
        if ($to[0] !== self::LITERAL) {
            return self::secret($to);
        }
        $arrow = $t[$k - 3] ?? null;
        return (self::op($arrow, '->') || self::op($arrow, '->>')) && Otlp::secret($to[1]);
    }

    /**
     * Per token, whether the statement names a literal there as a secret beyond the column it is bound to: also through
     * a call (`password = crypt('…')`), by a call named so (`PASSWORD('…')`), by the key before it in a call that takes
     * keys and values, and joined to a secret with `||`.
     *
     * @return list<bool>
     */
    private static function named(array $t, bool $mysql): array
    {
        $secret = array_fill(0, count($t), false);
        self::insertCalls($t, $mysql, $secret);
        // `CREATE TABLE sessions (…)` declares columns; nothing in the list is a session's.
        $calls = !self::is($t[0] ?? null, 'CREATE')
            || !array_filter(array_slice($t, 0, 4), static fn(array $token): bool => self::is($token, 'TABLE'));
        // Per open parenthesis: whether all in it is secret, which of its arguments are keys, the argument reached.
        $open = [];
        foreach ($t as $k => $token) {
            $last = count($open) - 1;
            if (self::op($token, '(')) {
                for ($call = $k; $call >= 1 && in_array($t[$call - 1][0], [self::WORD, self::IDENT], true); --$call) {
                    if (!self::op($t[--$call - 1] ?? null, '.')) {
                        break;
                    }
                }
                $all = ($last >= 0 && $open[$last][0]) || self::assigned($t, $call)
                    || ($calls && self::secret($t[$k - 1] ?? null));
                $open[] = [$all, match (self::name($t[$k - 1] ?? null)) {
                    'set_config' => static fn(int $n): bool => $n === 0,
                    'json_build_object', 'jsonb_build_object', 'json_object' => static fn(int $n): bool => $n % 2 === 0,
                    'json_set', 'json_insert', 'json_replace' => static fn(int $n): bool => $n % 2 === 1,
                    default => null,
                }, 0];
            } elseif (self::op($token, ')')) {
                array_pop($open);
            } elseif (self::op($token, ',')) {
                if ($last >= 0) {
                    ++$open[$last][2];
                }
            } elseif ($token[0] === self::LITERAL) {
                [$all, $keys, $n] = $open[$last] ?? [false, null, 0];
                $secret[$k] = $secret[$k] || $all || self::introduced($t, $k) || self::assigned($t, $k)
                    || ($keys !== null && $n >= 1 && $keys($n - 1) && self::op($t[$k - 1], ',')
                        && $t[$k - 2][0] === self::LITERAL && Otlp::secret($t[$k - 2][1]))
                    || ($k >= 2 && self::op($t[$k - 1], '||') && $secret[$k - 2]);
            }
        }
        return $secret;
    }

    /** The literals inside a call at the place of a secret column in an `INSERT` with a column list. */
    private static function insertCalls(array $t, bool $mysql, array &$secret): void
    {
        [$names, $i] = self::insertNames($t, $mysql) ?? [[], count($t)];
        for ($depth = $position = 0; $i < count($t); ++$i) {
            if (self::op($t[$i], '(')) {
                if (++$depth === 1) {
                    $position = 0;
                }
            } elseif (self::op($t[$i], ')')) {
                if (--$depth < 0) {
                    return;
                }
            } elseif (self::op($t[$i], ',')) {
                $position += (int) ($depth === 1);
            } elseif ($depth === 0) {
                return; // `ON CONFLICT …`, `RETURNING …`: past the tuples.
            } elseif ($t[$i][0] === self::LITERAL) {
                $secret[$i] = Otlp::secret($names[$position] ?? '');
            }
        }
    }

    /** @return ?array{list<string>,int} the columns an `INSERT` or `REPLACE` lists and where its first tuple starts */
    private static function insertNames(array $t, bool $mysql): ?array
    {
        if (!self::is($t[0] ?? null, 'INSERT', 'REPLACE')) {
            return null;
        }
        for ($i = 1; self::is($t[$i] ?? null, ...self::MODIFIERS[(int) $mysql]); ++$i);
        $i += (int) self::is($t[$i] ?? null, 'INTO');
        if (self::name($t[$i] ?? null) === null) {
            return null;
        }
        while (self::op($t[$i + 1] ?? null, '.') && self::name($t[$i + 2] ?? null) !== null) {
            $i += 2;
        }
        if (!self::op($t[++$i] ?? null, '(')) {
            return null;
        }
        $names = [];
        do {
            $name = self::name($t[++$i] ?? null);
            if ($name === null) {
                return null;
            }
            $names[] = $name;
        } while (self::op($t[++$i] ?? null, ','));
        return self::op($t[$i] ?? null, ')') && self::is($t[$i + 1] ?? null, 'VALUES', 'VALUE')
            ? [$names, $i + 2] : null;
    }

    /** @return array<int,string> per literal the column it is bound to; `$` in a later tuple of an `INSERT` */
    private static function columns(array $t, bool $mysql): array
    {
        $columns = [];
        [$names, $i] = self::insertNames($t, $mysql) ?? [[], count($t)];
        for ($tuple = 0; self::op($t[$i] ?? null, '('); ++$tuple, ++$i) {
            for ($depth = $position = 0; $i < count($t); ++$i) {
                if (self::op($t[$i], '(')) {
                    ++$depth;
                } elseif (self::op($t[$i], ')')) {
                    if (--$depth === 0) {
                        break;
                    }
                } elseif ($depth === 1 && self::op($t[$i], ',')) {
                    ++$position;
                } elseif ($t[$i][0] === self::LITERAL) {
                    $column = $depth === 1 ? $names[$position] ?? null : null;
                    if ($column !== null || $tuple >= self::MAX_INSERT_TUPLES) {
                        $columns[$i] = $column ?? '$';
                    }
                }
            }
            if (!self::op($t[++$i] ?? null, ',')) {
                break;
            }
        }
        $lists = []; // Per open parenthesis, the column whose `IN` list it opens.
        foreach ($t as $k => $token) {
            if (self::op($token, '(')) {
                $lists[] = self::is($t[$k - 1] ?? null, 'IN')
                    ? self::name($t[$k - (self::is($t[$k - 2] ?? null, 'NOT') ? 3 : 2)] ?? null) : null;
            } elseif (self::op($token, ')')) {
                array_pop($lists);
            } elseif ($token[0] === self::LITERAL && !isset($columns[$k])) {
                $column = self::compared($t, $k) ?? ($lists ? end($lists) : null) ?? self::between($t, $k);
                if ($column !== null) {
                    $columns[$k] = $column;
                }
            }
        }
        return $columns;
    }

    /** The column a literal at $k is compared with, on either side. */
    private static function compared(array $t, int $k): ?string
    {
        if (self::comparison($t[$k - 1] ?? null)) {
            $not = self::is($t[$k - 1], 'LIKE', 'ILIKE') && self::is($t[$k - 2] ?? null, 'NOT');
            $name = self::name($t[$k - ($not ? 3 : 2)] ?? null);
            if ($name !== null) {
                return $name;
            }
        }
        if (self::comparison($t[$k + 1] ?? null)) {
            $at = $k + 2;
        } elseif (self::is($t[$k + 1] ?? null, 'NOT') && self::is($t[$k + 2] ?? null, 'LIKE', 'ILIKE')) {
            $at = $k + 3;
        } else {
            return null;
        }
        $name = self::name($t[$at] ?? null);
        while ($name !== null && self::op($t[$at + 1] ?? null, '.') && ($part = self::name($t[$at + 2] ?? null)) !== null) {
            $name = $part;
            $at += 2;
        }
        return self::op($t[$at + 1] ?? null, '(') ? null : $name; // A function call is not a column.
    }

    private static function between(array $t, int $k): ?string
    {
        if (self::is($t[$k - 1] ?? null, 'BETWEEN')) {
            return self::name($t[$k - 2] ?? null);
        }
        return $k >= 4 && self::is($t[$k - 1], 'AND') && $t[$k - 2][0] === self::LITERAL
            && self::is($t[$k - 3], 'BETWEEN') ? self::name($t[$k - 4]) : null;
    }
}
