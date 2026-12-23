<?php

declare(strict_types=1);

namespace Ember\Pure;

/**
 * Rewrites the scalars of a JSON document in place. It follows a prefix as far as it goes, so a body cut by the
 * capture limit keeps what the limit left; text after a syntax error has no path and is removed.
 *
 * @internal
 */
final class JsonRedaction
{
    private const SPACE = " \t\r\n";
    private const MAX_DEPTH = 128; // Deeper JSON is invalid to the observation too.
    // The document ended early, or does not parse.
    private const END = 1;
    private const SYNTAX = 2;

    private readonly int $length;
    private int $at = 0;
    private string $out = '';
    private int $copied = 0;

    public function __construct(private readonly Redaction $redaction, private readonly bool $secrets,
        #[\SensitiveParameter] private readonly string $text)
    {
        $this->length = strlen($text);
    }

    /** @param array{int,bool} $around what {@see Redaction::judge()} says about the part */
    public function run(string $path, array $around): string
    {
        $stop = $this->value($path, $around, 0);
        if ($stop === 0 && $this->peek() !== null) {
            $stop = self::SYNTAX;
        }
        // Keep the offending byte: the observation must still see a document that does not parse.
        $end = $stop === self::SYNTAX ? min($this->at + 1, $this->length) : $this->length;
        return $this->out . substr($this->text, $this->copied, $end - $this->copied);
    }

    /** The next byte that is not whitespace, not consumed; null at the end. */
    private function peek(): ?string
    {
        $this->at += strspn($this->text, self::SPACE, $this->at);
        return $this->text[$this->at] ?? null;
    }

    /** Past the string that starts here; false when it does not end. */
    private function string(): bool
    {
        for (++$this->at; $this->at < $this->length; $this->at += 2) {
            $this->at += strcspn($this->text, '"\\', $this->at);
            if (($this->text[$this->at] ?? '') === '"') {
                ++$this->at;
                return true;
            }
        }
        $this->at = $this->length;
        return false;
    }

    /** @return int 0, END or SYNTAX */
    private function value(string $path, array $verdict, int $depth): int
    {
        $first = $this->peek();
        if ($first === null) {
            return self::END;
        }
        if ($first === '{' || $first === '[') {
            if ($depth === self::MAX_DEPTH) {
                return self::SYNTAX;
            }
            ++$this->at;
            return $first === '{' ? $this->object($path, $verdict, $depth + 1) : $this->list($path, $verdict, $depth + 1);
        }
        $start = $this->at;
        $ended = true;
        if ($first === '"') {
            $ended = $this->string();
        } else {
            $this->at += strcspn($this->text, ',]}:{["' . self::SPACE, $this->at);
            if ($this->at === $start) {
                return self::SYNTAX;
            }
        }
        if ($this->redaction->redacts($verdict, $this->secrets)) {
            $this->out .= substr($this->text, $this->copied, $start - $this->copied) . '"' . Redaction::REDACTED . '"';
            $this->copied = $this->at;
        }
        return $ended ? 0 : self::END;
    }

    private function object(string $path, array $verdict, int $depth): int
    {
        if ($this->peek() === '}') {
            ++$this->at;
            return 0;
        }
        while (($next = $this->peek()) === '"') {
            $start = $this->at;
            if (!$this->string()) {
                return self::END;
            }
            $key = json_decode(HttpText::lossy(substr($this->text, $start, $this->at - $start)));
            if (!is_string($key)) {
                return self::SYNTAX;
            }
            if (($next = $this->peek()) !== ':') {
                break;
            }
            ++$this->at;
            $inner = "$path.$key";
            if ($stop = $this->value($inner, $this->redaction->judge($inner, $key, $verdict), $depth)) {
                return $stop;
            }
            $next = $this->peek();
            if ($next !== ',') {
                if ($next === '}') {
                    ++$this->at;
                    return 0;
                }
                break;
            }
            ++$this->at;
        }
        return $next === null ? self::END : self::SYNTAX;
    }

    private function list(string $path, array $verdict, int $depth): int
    {
        if ($this->peek() === ']') {
            ++$this->at;
            return 0;
        }
        $path .= '[]';
        $verdict = $this->redaction->judge($path, '', $verdict);
        while (true) {
            if ($stop = $this->value($path, $verdict, $depth)) {
                return $stop;
            }
            $next = $this->peek();
            if ($next !== ',') {
                break;
            }
            ++$this->at;
        }
        if ($next === ']') {
            ++$this->at;
            return 0;
        }
        return $next === null ? self::END : self::SYNTAX;
    }
}
