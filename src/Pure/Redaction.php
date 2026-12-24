<?php

declare(strict_types=1);

namespace Ember\Pure;

use Ember\Otlp;
use Ember\Protobuf as Pb;
use InvalidArgumentException;
use RuntimeException;
use SensitiveParameterValue;
use UnexpectedValueException;

/**
 * detect::redact (docs/contract.md, "Redaction") for the HTTP events and spans the worker seals.
 *
 * Two passes: the first applies the rules and the identity key before an item is observed. The second ($secrets)
 * removes the values of secret fields from the evidence once it is observed. Both return the same bytes when they
 * change nothing.
 *
 * @internal
 */
final class Redaction
{
    public const REDACTED = '[redacted]';
    /** A value no rule matched, under no secret name: the last matching rule's position and whether it is secret. */
    private const NONE = [-1, false];
    private const MAX_RULES = 128;
    private const MAX_RULE = 256;
    private const MAX_PATH = 1024; // Longer paths are redacted when any rule could reach them.
    private const MAX_KEY_FILE = 4096;
    /** char::is_whitespace */
    private const SPACE = '\x{9}-\x{d}\x{20}\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}';
    // What stands before a literal of a rule: nothing, `*` (any characters) or `**.` (any whole segments).
    private const START = 0;
    private const ANY = 1;
    private const SEGMENTS = 2;
    /** Headers that name the client's address. An identity key redacts them: the address travels as its HMAC. */
    private const ADDRESS_HEADERS = ['cf-connecting-ip', 'cf-connecting-ipv6', 'client-ip', 'fastly-client-ip',
        'fly-client-ip', 'forwarded', 'true-client-ip', 'x-appengine-user-ip', 'x-azure-clientip', 'x-client-ip',
        'x-cluster-client-ip', 'x-envoy-external-address', 'x-forwarded-for', 'x-original-forwarded-for', 'x-real-ip'];
    private const IDENTITY_ATTRIBUTES = ['enduser.id' => 'user', 'user.id' => 'user', 'client.address' => 'address',
        'client.socket.address' => 'address', 'http.client_ip' => 'address', 'net.sock.peer.addr' => 'address',
        'network.peer.address' => 'address', 'source.address' => 'address'];

    /**
     * @var list<array{bool,list<array{int,string}>,int,string}> whether a rule keeps what it matches, its literals
     * with what stands before them, and the last one of these, which ends the path
     */
    private array $rules = [];
    private ?SensitiveParameterValue $identity;

    /** @param string $rules separated by commas or whitespace */
    public function __construct(string $rules = '', #[\SensitiveParameter] string $identityKey = '')
    {
        $rules = preg_split('/[,' . self::SPACE . ']+/u', $rules, -1, PREG_SPLIT_NO_EMPTY);
        if ($rules === false || count($rules) > self::MAX_RULES) {
            throw new InvalidArgumentException('Invalid redact setting: expected at most ' . self::MAX_RULES . ' rules');
        }
        foreach ($rules as $rule) {
            $this->rules[] = self::rule($rule);
        }
        $length = strlen($identityKey);
        if ($length !== 0 && ($length < 32 || $length > 1024)) {
            throw new InvalidArgumentException('Invalid identity key file: expected a key of 32-1024 bytes');
        }
        $this->identity = $length === 0 ? null : new SensitiveParameterValue($identityKey);
    }

    /** Errors name the setting, never a rule or the key. */
    public static function load(string $rules, string $identityKeyFile): self
    {
        $identityKeyFile = trim($identityKeyFile);
        if ($identityKeyFile === '') {
            return new self($rules);
        }
        try {
            $bytes = str_starts_with($identityKeyFile, '/')
                ? ConnectionKey::readFile($identityKeyFile, self::MAX_KEY_FILE) : '';
        } catch (RuntimeException) {
            $bytes = '';
        }
        $key = trim($bytes, " \t\r\n\f");
        if ($key === '') {
            throw new InvalidArgumentException('Invalid identity key file: expected the absolute path of a readable key');
        }
        try {
            return new self($rules, $key);
        } finally {
            sodium_memzero($bytes);
        }
    }

    public function __debugInfo(): array
    {
        return ['rules' => count($this->rules), 'identity' => $this->identity !== null];
    }

    public function __serialize(): array
    {
        throw new RuntimeException('Identity keys cannot be persisted');
    }

    /** @return array{bool,list<array{int,string}>,int,string} */
    private static function rule(string $rule): array
    {
        $keep = $rule[0] === '!';
        $pattern = strtolower($keep ? substr($rule, 1) : $rule);
        $n = strlen($pattern);
        if ($n === 0 || $n > self::MAX_RULE || $pattern[0] === '!') {
            throw new InvalidArgumentException('Invalid redact setting: a rule is 1-' . self::MAX_RULE
                . ' bytes after an optional `!`');
        }
        $parts = [];
        [$gap, $literal] = [self::START, ''];
        for ($i = 0; $i < $n; ++$i) {
            if ($pattern[$i] !== '*') {
                $literal .= $pattern[$i];
                continue;
            }
            if (($literal === '' ? $gap !== self::ANY : str_ends_with($literal, '.'))
                && substr($pattern, $i, 3) === '**.') {
                $next = self::SEGMENTS;
                $i += 2;
            } else {
                $next = self::ANY;
            }
            // Adjacent wildcards match what the widest of them does.
            if ($literal !== '' || $gap === self::START) {
                $parts[] = [$gap, $literal];
                $gap = $next;
            } elseif ($next === self::ANY) {
                $gap = self::ANY;
            }
            $literal = '';
        }
        return [$keep, $parts, $gap, $literal];
    }

    /**
     * Whether the whole of the lowercase $path matches. A literal's first occurrence leaves the later ones the most
     * to match, so nothing is tried twice.
     */
    private static function matches(array $rule, string $path): bool
    {
        [, $parts, $gap, $last] = $rule;
        if (!str_ends_with($path, $last)) {
            return false;
        }
        $at = 0;
        foreach ($parts as [$before, $literal]) {
            $length = strlen($literal);
            if ($before === self::ANY) {
                $found = strpos($path, $literal, $at);
            } elseif (substr_compare($path, $literal, $at, $length) === 0) {
                $found = $at;
            } else {
                $found = $before === self::START ? false : strpos($path, '.' . $literal, $at);
                $length += (int) ($found !== false);
            }
            if ($found === false) {
                return false;
            }
            $at = $found + $length;
        }
        $start = strlen($path) - strlen($last);
        return $start === $at || ($start > $at && ($gap === self::ANY
            || ($gap === self::SEGMENTS && $path[$start - 1] === '.')));
    }

    /** Whether a rule that redacts can match $part or a path below it. */
    private static function reaches(array $rule, string $part): bool
    {
        [$keep, $parts, , $last] = $rule;
        if ($keep) {
            return false;
        }
        $part = strtolower($part);
        $literal = $parts[0][1] ?? $last;
        return str_starts_with($literal, $part . '.')
            || ($parts ? str_starts_with($part . '.', $literal) : $literal === $part);
    }

    private function reached(string $part): bool
    {
        foreach ($this->rules as $rule) {
            if (self::reaches($rule, $part)) {
                return true;
            }
        }
        return false;
    }

    /**
     * What the rules say about a value: the last rule that matches it or a field $around it, and whether its name or
     * the name of a field around it is secret.
     *
     * @param array{int,bool} $around
     * @return array{int,bool}
     */
    public function judge(string $path, string $name, array $around = self::NONE): array
    {
        [$matched, $secret] = $around;
        $i = count($this->rules) - 1;
        if ($i > $matched) {
            $long = strlen($path) > self::MAX_PATH;
            $path = $long ? substr($path, 0, strcspn($path, '.')) : strtolower($path);
            for (; $i > $matched; --$i) {
                if ($long ? self::reaches($this->rules[$i], $path) : self::matches($this->rules[$i], $path)) {
                    $matched = $i;
                }
            }
        }
        return [$matched, $secret || Otlp::secret($name)];
    }

    /** @param array{int,bool} $verdict */
    public function redacts(array $verdict, bool $secrets): bool
    {
        [$rule, $secret] = $verdict;
        return $secrets ? $rule < 0 && $secret : $rule >= 0 && !$this->rules[$rule][0];
    }

    private function hmac(string $domain, string $value): string
    {
        return $value === '' ? '' : hash_hmac('sha256', $domain . ':' . $value, $this->identity->getValue());
    }

    /** @param array<int,callable(string):string> $edits replacements of length-delimited fields */
    private static function rewrite(string $bytes, array $edits): string
    {
        $out = '';
        $changed = false;
        foreach (Wire::fields($bytes, PHP_INT_MAX) as [$tag, $type, $value]) {
            if ($type === 2) {
                if (isset($edits[$tag])) {
                    $new = $edits[$tag]($value);
                    $changed = $changed || $new !== $value;
                    $value = $new;
                }
                $out .= Pb::bytes($tag, $value);
            } else {
                $out .= Pb::varint($tag << 3 | $type) . match ($type) {
                    0 => Pb::varint($value),
                    1 => pack('P', $value),
                    5 => pack('V', $value),
                };
            }
        }
        return $changed ? $out : $bytes;
    }

    /** An encoded `http` Event. */
    public function event(#[\SensitiveParameter] string $event, bool $secrets = false): string
    {
        if (!$secrets && !$this->rules && !$this->identity) {
            return $event;
        }
        $edits = [9 => fn(string $part): string => $this->part($part, $secrets)];
        if (!$secrets && $this->identity) {
            foreach ([10 => 'address', 11 => 'user', 17 => 'actor'] as $tag => $domain) {
                $edits[$tag] = fn(string $value): string => $this->hmac($domain, $value);
            }
        }
        return self::rewrite($event, $edits);
    }

    private function part(#[\SensitiveParameter] string $bytes, bool $secrets): string
    {
        $part = Wire::one($bytes, [1 => 2, 3 => 0, 5 => 2, 7 => 0, 8 => 0], PHP_INT_MAX);
        // The service's own output is structure detection reads: a response's status and size.
        if (($part[8] ?? 0) === 1) {
            return $bytes;
        }
        $name = $part[1] ?? '';
        $data = $part[5] ?? '';
        $encoding = $part[3] ?? 0;
        $around = $this->judge($name, '');
        if ($encoding === 1) {
            return self::rewrite($bytes, [4 => fn(string $pair): string => $this->pair($name, $pair, $around, $secrets)]);
        }
        if ($data === '') {
            return $bytes;
        }
        $new = match ($encoding) {
            2 => (new JsonRedaction($this, $secrets, $data))->run($name, $around),
            3 => $this->form($name, $data, $around, $secrets),
            4 => $this->multipart($name, $data, $around, $secrets),
            // Nothing in it has a name, so a rule for any of it removes all of it.
            default => !$secrets && $this->reached($name) ? '' : $data,
        };
        if ($new === $data) {
            return $bytes;
        }
        // The content's size, not that of what replaced it.
        return self::rewrite($bytes, [5 => static fn(): string => $new])
            . (isset($part[7]) ? '' : Pb::uint(7, strlen($data)));
    }

    private function pair(string $part, #[\SensitiveParameter] string $bytes, array $around, bool $secrets): string
    {
        $pair = Wire::one($bytes, [1 => 2, 2 => 2]);
        $key = $pair[1] ?? '';
        if ($part === 'header') {
            // The SDK already replaced these two with the length of what they held.
            if ($key === 'authorization' || $key === 'cookie') {
                return $bytes;
            }
            $address = !$secrets && $this->identity && in_array(strtolower($key), self::ADDRESS_HEADERS, true);
        }
        return ($address ?? false) || $this->redacts($this->judge("$part.$key", $key, $around), $secrets)
            ? Pb::bytes(1, $key) . Pb::bytes(2, self::REDACTED) : $bytes;
    }

    private function form(string $name, #[\SensitiveParameter] string $data, array $around, bool $secrets): string
    {
        $pairs = explode('&', $data);
        foreach ($pairs as $i => $pair) {
            $end = strpos($pair, '=');
            if ($end !== false) {
                $key = HttpText::lossy(urldecode(HttpText::lossy(substr($pair, 0, $end))));
                if ($this->redacts($this->judge("$name.$key", $key, $around), $secrets)) {
                    $pairs[$i] = substr($pair, 0, $end + 1) . self::REDACTED;
                }
            }
        }
        return implode('&', $pairs);
    }

    /** Fields by the name their part declares. A body without a leading boundary is removed. */
    private function multipart(string $name, #[\SensitiveParameter] string $data, array $around, bool $secrets): string
    {
        if (!$secrets && !$this->reached($name)) {
            return $data;
        }
        $line = strpos($data, "\r\n");
        if ($line === false || $line <= 2 || !str_starts_with($data, '--')) {
            return '';
        }
        $boundary = substr($data, 0, $line);
        $parts = explode("\r\n" . $boundary, substr($data, $line));
        foreach ($parts as $i => $part) {
            $end = strpos($part, "\r\n\r\n");
            if ($end === false || $end + 4 === strlen($part)) {
                continue;
            }
            $head = substr($part, 0, $end + 4);
            // A part without a readable name is redacted with the body around it only.
            $field = self::dispositionName(HttpText::lossy($head));
            if ($this->redacts($this->judge("$name.$field", $field, $around), $secrets)) {
                $parts[$i] = $head . self::REDACTED;
            }
        }
        return $boundary . implode("\r\n" . $boundary, $parts);
    }

    /** The `name` parameter of a part's `Content-Disposition`. */
    private static function dispositionName(string $head): string
    {
        foreach (explode("\r\n", $head) as $line) {
            $colon = strpos($line, ':');
            if ($colon === false || strtolower(self::trim(substr($line, 0, $colon))) !== 'content-disposition') {
                continue;
            }
            $lower = strtolower($line);
            for ($at = 0; ($at = strpos($lower, 'name=', $at)) !== false; $at += 5) {
                if ($at < 4 || substr_compare($lower, 'file', $at - 4, 4) !== 0) {
                    break;
                }
            }
            if ($at === false) {
                return '';
            }
            $at += 5;
            if (($line[$at] ?? '') !== '"') {
                return self::trim(substr($line, $at, strcspn($line, ';', $at)));
            }
            $name = '';
            for (++$at, $n = strlen($line); $at < $n; $at += 2) {
                $length = strcspn($line, '"\\', $at);
                $name .= substr($line, $at, $length);
                $at += $length;
                if (($line[$at] ?? '"') === '"') {
                    break;
                }
                $name .= $line[$at + 1] ?? '';
            }
            return $name;
        }
        return '';
    }

    private static function trim(string $text): string
    {
        return preg_replace('/^[' . self::SPACE . ']+|[' . self::SPACE . ']+$/Du', '', $text)
            ?? throw new UnexpectedValueException('Invalid HTTP body text');
    }

    /** An encoded OTLP Resource. */
    public function resource(#[\SensitiveParameter] string $resource, bool $secrets = false): string
    {
        return $this->skips($resource, $secrets) ? $resource
            : self::rewrite($resource, [1 => $this->attributes('resource', $secrets)]);
    }

    /** An encoded InstrumentationScope. */
    public function scope(#[\SensitiveParameter] string $scope, bool $secrets = false): string
    {
        return $this->skips($scope, $secrets) ? $scope
            : self::rewrite($scope, [3 => $this->attributes('scope', $secrets)]);
    }

    /** An encoded Span. */
    public function span(#[\SensitiveParameter] string $span, bool $secrets = false): string
    {
        if ($this->skips($span, $secrets)) {
            return $span;
        }
        $kind = Wire::one($span, [6 => 0], PHP_INT_MAX)[6] ?? 0;
        $event = $this->attributes('event', $secrets);
        $link = $this->attributes('link', $secrets);
        $edits = [
            9 => $this->attributes('span', $secrets, $kind),
            11 => static fn(string $bytes): string => self::rewrite($bytes, [3 => $event]),
            13 => static fn(string $bytes): string => self::rewrite($bytes, [4 => $link]),
        ];
        if ($this->redacts($this->judge('span.status.message', ''), $secrets)) {
            $edits[15] = static fn(string $bytes): string => self::rewrite($bytes,
                [2 => static fn(string $message): string => $message === '' ? '' : self::REDACTED]);
        }
        return self::rewrite($span, $edits);
    }

    /** OTLP writes attribute keys as they are: bytes that hold no secret name hold no secret attribute. */
    private function skips(string $bytes, bool $secrets): bool
    {
        return $secrets ? !Otlp::secret($bytes) : !$this->rules && !$this->identity;
    }

    /** @return \Closure(string):string */
    private function attributes(string $scope, bool $secrets, ?int $kind = null): \Closure
    {
        return fn(string $bytes): string => $this->attribute($bytes, $scope, $kind, $secrets);
    }

    private function attribute(#[\SensitiveParameter] string $bytes, string $scope, ?int $kind, bool $secrets): string
    {
        $attribute = Wire::one($bytes, [1 => 2, 2 => 2]);
        $key = $attribute[1] ?? '';
        $value = Wire::one($attribute[2] ?? '', [1 => 2, 2 => 0, 3 => 0, 4 => 1, 5 => 2, 6 => 2, 7 => 2, 8 => 0]);
        $text = $value[1] ?? (isset($value[3]) ? (string) $value[3] : null);
        // Structure: routes, methods, selectors and response measurements name what a trace is.
        if (!$value || ($text !== null && Traces::readable("#$scope.", $kind, $key, $text))) {
            return $bytes;
        }
        if ($this->redacts($this->judge("$scope.$key", $key), $secrets)) {
            $new = self::REDACTED;
        } elseif (!$secrets && $this->identity && (string) $text !== '' && isset(self::IDENTITY_ATTRIBUTES[$key])) {
            $new = $this->hmac(self::IDENTITY_ATTRIBUTES[$key], $text);
        } else {
            return $secrets && isset($value[6]) ? self::nested($bytes) : $bytes;
        }
        return self::rewrite($bytes, [2 => static fn(): string => Pb::bytes(1, $new)]);
    }

    /** Secret names inside a map-valued attribute. */
    private static function nested(#[\SensitiveParameter] string $attribute): string
    {
        return self::rewrite($attribute, [2 => static fn(string $value): string => self::rewrite($value,
            [6 => static fn(string $list): string => self::rewrite($list, [1 => static function (string $item): string {
                return Otlp::secret(Wire::one($item, [1 => 2])[1] ?? '')
                    ? self::rewrite($item, [2 => static fn(): string => Pb::bytes(1, self::REDACTED)])
                    : self::nested($item);
            }])])]);
    }
}
