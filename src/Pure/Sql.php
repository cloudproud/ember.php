<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Otlp;

/**
 * detect::sql's mask for the statements in span attributes: which literals of a statement hold a secret, by the column
 * they are bound to and by what the statement says about them. Function by function as in Rust. {@see Access} reads
 * statements with the same tokens.
 *
 * @internal
 */
final class Sql extends \Ember\Sql
{
    // What becomes of a literal or a comment. NESTED: only what a statement inside it names. SCRUB: the secrets inside it.
    public const KEEP = 0;
    public const REDACT = 1;
    public const NESTED = 2;
    public const SCRUB = 3;
    /** The type of an operator. */
    public const OP = parent::OP;
    /** A statement inside a statement's literal is masked too, this deep. */
    private const MAX_NESTED = 4;
    private const MAX_INSERT_TUPLES = 32;
    /** What ends a list of tables. */
    private const AFTER_TABLES = ['WHERE', 'GROUP', 'ORDER', 'HAVING', 'LIMIT', 'OFFSET', 'FETCH', 'FOR', 'WINDOW', 'UNION', 'INTERSECT',
        'EXCEPT', 'SELECT', 'SET', 'VALUES', 'RETURNING'];
    /** What a query starts with, or a statement inside one. */
    private const QUERIES = ['SELECT', 'WITH', 'INSERT', 'UPDATE', 'DELETE', 'MERGE', 'REPLACE', 'VALUES'];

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

    protected function stringLiteral(int $open, int $end, string $quote, bool $escapes): array
    {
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

    // What the statement says. $t is its tokens; positions outside it match nothing.

    /**
     * The tokens {@see Access} reads. Behind the text of each stands what it is compared by: a bare word in capitals, an operator
     * as it is, and '' for anything else.
     *
     * @return ?list<array{int,string,string}> null for a statement that does not end
     */
    public static function tokens(#[\SensitiveParameter] string $sql, bool $mysql): ?array
    {
        $lexer = new self($sql, $mysql);
        $tokens = [];
        while (($token = $lexer->next()) !== null) {
            [$type, $text] = $token;
            // `id=?`: PostgreSQL reads one operator there. Its own that end so are `@?` and, as a driver escapes it, `??`.
            if ($type === self::OP && strlen($text) > 1 && str_ends_with($text, '?') && $text !== '@?' && !str_ends_with($text, '??')) {
                $operator = substr($text, 0, -1);
                $tokens[] = [self::OP, $operator, $operator];
                $tokens[] = [self::OP, '?', '?'];
                continue;
            }
            $token[] = $type === self::OP ? $text : ($type <= self::WORD ? strtoupper($text) : '');
            $tokens[] = $token;
        }
        return $lexer->complete ? $tokens : null;
    }

    private static function op(?array $token, string $op): bool
    {
        return $token !== null && $token[0] === self::OP && $token[1] === $op;
    }

    private static function is(?array $token, string ...$words): bool
    {
        return $token !== null && $token[0] <= self::WORD && in_array(strtoupper($token[1]), $words, true);
    }

    /** An identifier as written: a quoted one, or a bare word that is not reserved. */
    public static function identifier(?array $token): ?string
    {
        return $token !== null && ($token[0] === self::WORD || $token[0] === self::IDENT) ? $token[1] : null;
    }

    private static function name(?array $token): ?string
    {
        $name = self::identifier($token);
        return $name === null ? null : mb_strtolower($name, 'UTF-8');
    }

    /** A bare word, also a reserved one. */
    public static function word(?array $token): ?string
    {
        return $token !== null && $token[0] <= self::WORD ? $token[1] : null;
    }

    public static function literal(?array $token): ?string
    {
        return $token !== null && $token[0] === self::LITERAL ? $token[1] : null;
    }

    /**
     * The table named from $i on, a qualified name's last part, behind the dialect's modifiers and the word $skip.
     *
     * @param list<array{int,string,string}> $t {@see self::tokens()}
     * @return ?array{string,int} and behind the last token that was looked at
     */
    public static function table(array $t, int $i, bool $mysql, string $skip = ''): ?array
    {
        // `ONLY (users)`, and SQL Server's `[users]`
        for ($modified = false; isset($t[$i]); ++$i) {
            $is = $t[$i][2];
            if (in_array($is, self::MODIFIERS[(int) $mysql], true)) {
                $modified = true;
            } elseif ($modified && $is === '(') {
                $modified = false;
            } elseif ($is !== '[' && ($skip === '' || $is !== $skip)) {
                break;
            }
        }
        $part = self::identifier($t[$i] ?? null);
        if ($part === null) {
            return null;
        }
        $next = static function () use ($t, &$i): ?array {
            do {
                $token = $t[++$i] ?? null;
            } while ($token !== null && ($token[2] === '[' || $token[2] === ']'));
            return $token;
        };
        do {
            $name = $part;
            // Behind a dot a reserved word is a name too.
            $part = ($next()[2] ?? '') === '.' ? $next() : null;
            $part = self::identifier($part) ?? self::word($part);
        } while ($part !== null);
        return [$name, min($i + 1, count($t))];
    }

    /**
     * Every table a statement names, those of the queries inside it too, in its order and as often as it does.
     *
     * @param list<array{int,string,string}> $t {@see self::tokens()}
     * @return list<string>
     */
    public static function tables(array $t, bool $mysql): array
    {
        // What stands between two parentheses, or outside all: whether it is the words of a call (`EXTRACT(year FROM day)` reads
        // no table); a list of tables, which commas and parentheses go on with (`FROM a, (b JOIN c), d`); of a `DELETE` or a
        // `MERGE`, whose `USING` names tables and not columns; and after a `JOIN`, whose `USING` names columns.
        $call = $list = $others = $joined = false;
        $levels = $out = [];
        foreach ($t as $k => [$type, , $is]) {
            $before = $t[$k - 1][2] ?? null;
            $named = false;
            if ($is === '(') {
                $query = in_array($t[$k + 1][2] ?? '', self::QUERIES, true);
                $using = $others && !$joined && $before === 'USING';
                $list = $list || $using;
                $levels[] = [$call, $list, $others, $joined];
                $named = $list && !$query && ($using || in_array($before, [',', '(', 'FROM', 'JOIN', 'STRAIGHT_JOIN'], true));
                $call = !$query && self::identifier($t[$k - 1] ?? null) !== null;
                $list = $named;
                $others = $joined = false;
            } elseif ($is === ')') {
                [$call, $list, $others, $joined] = array_pop($levels) ?? [$call, $list, $others, $joined];
            } elseif ($is === ',') {
                $named = $list;
            } elseif ($type <= self::WORD && $before !== '.') {
                $named = match ($is) {
                    'JOIN', 'STRAIGHT_JOIN', 'INTO' => true,
                    // `a IS DISTINCT FROM b` compares.
                    'FROM' => !$call && $before !== 'DISTINCT',
                    'USING' => $others && ($t[$k + 1][2] ?? '') !== '(',
                    // `ON DUPLICATE KEY UPDATE`, `DO UPDATE`, `FOR UPDATE`, `THEN UPDATE`
                    'UPDATE' => !in_array($before, ['KEY', 'DO', 'FOR', 'THEN', 'ON'], true),
                    // `REPLACE a (b)`, and where it needs no `FROM` `DELETE a`
                    'INSERT', 'REPLACE', 'DELETE' => in_array($before, [null, '(', ')'], true),
                    default => false,
                };
                $others = $others || $is === 'DELETE' || $is === 'MERGE';
                $joined = $joined || $is === 'JOIN' || $is === 'STRAIGHT_JOIN';
                if (!$named && in_array($is, self::AFTER_TABLES, true)) {
                    $list = false;
                }
            }
            if ($named) {
                $found = self::table($t, $k + 1, $mysql, 'LATERAL');
                // `INSERT INTO a (b, c)`: what follows are columns.
                $list = $list || in_array($is, ['FROM', 'JOIN', 'STRAIGHT_JOIN', 'USING'], true) || ($is === 'UPDATE' && $found !== null);
                if ($found !== null) {
                    $out[] = $found[0];
                }
            }
        }
        return $out;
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
