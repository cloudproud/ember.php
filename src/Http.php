<?php

namespace Ember;

use Ember\Protobuf as Pb;

/**
 * The `http` event of a request (docs/contract.md, "PHP HTTP mapping"), as the extension maps it. Address parsing,
 * the trusted-proxy walk, `traceparent`, query decoding and UTF-8 replacement mirror the Go SDK.
 *
 * @internal
 */
final class Http
{
    /** Event.actor is cut to this many bytes (after UTF-8 replacement), at a UTF-8 boundary. */
    private const ACTOR_LIMIT = 256;
    /** Pairs of Event.fingerprint, and bytes of a value. */
    public const TRAITS = 32;
    public const TRAIT_LIMIT = 1024;
    /** Header names that change from one request of a client to the next, or that a proxy adds. */
    private const UNSTABLE = '/^(?:(?:authorization|b3|baggage|cookie|forwarded|origin|range|referer|traceparent|tracestate'
        . '|true-client-ip|via)$|cdn-|cf-|cloudfront-|content-|fastly-|fly-|if-|x-)/D';

    /**
     * The submission of the request's `http` event, sent again without $access, then without part data, when too large;
     * null when even that does not fit.
     *
     * @param array $s $_SERVER as the server passed it
     * @param string|null $actor what the script set, over the configured actor key
     * @param int $size bytes the script output
     * @param array<string> $fingerprint valid pairs the service set, over the adapter's
     * @param int $duration microseconds the request took; 0 when unknown
     * @param string $access the encoded `Access`, '' for none
     */
    public static function submission(array $s, Config $config, string $request, string $principal, ?string $actor,
        int $size, ?string $route = null, ?string $body = null, ?int $status = null, array $fingerprint = [],
        int $duration = 0, string $access = ''): ?string
    {
        $limit = $config->captureLimit;
        $id = self::serverVar($s, 'HTTP_X_REQUEST_ID');
        if ($id === '') {
            $id = self::uuid();
        }
        $uri = self::serverVar($s, 'REQUEST_URI');
        $q = \strpos($uri, '?');
        $path = self::unescape($q === false ? $uri : \substr($uri, 0, $q), false);
        $query = $q === false ? '' : \substr($uri, $q + 1);
        $method = \strtr(self::serverVar($s, 'REQUEST_METHOD'), 'abcdefghijklmnopqrstuvwxyz',
            'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
        $status = $status ?? \http_response_code();
        // A miss the router reported, or a method its route does not allow. Without a router ($route null) neither is known.
        $unmatched = $route !== null && ($status === 405 || ($status === 404 && $route === ''));
        $script = $unmatched ? '' : self::serverVar($s, 'SCRIPT_NAME');
        // An absolute-form target can have no path, which means "/".
        $template = $route ?: ($script !== '' ? $script : ($path !== '' ? $path : '/'));
        [$traceId, $parentId, $sampled] = self::traceParent(self::serverVar($s, 'HTTP_TRACEPARENT'));
        $nets = self::networks($config->trustedProxies);
        $client = self::clientAddress($s, $nets);
        $actor = self::capActor($actor ?? self::actor($s, $config->actor, $client));
        $ts = (int) \floor((float) ($s['REQUEST_TIME_FLOAT'] ?? 0) * 1000);

        // body
        $cl = self::serverVar($s, 'CONTENT_LENGTH');
        $cl = $cl !== '' && \strlen($cl) <= 18 && \strspn($cl, '0123456789') === \strlen($cl) ? (int) $cl : -1;
        $encoding = self::bodyEncoding(self::serverVar($s, 'CONTENT_TYPE'));
        $data = '';
        if ($encoding === 4) {
            // PHP consumed the multipart body itself
            $bodySize = \max($cl, 0);
        } elseif ($body !== null) {
            $bodySize = \max($cl, \strlen($body));
            $data = \substr($body, 0, \min($limit, Client::MAX_SUBMISSION + 1));
        } else {
            $seen = 0;
            $in = \fopen('php://input', 'rb');
            if ($in) {
                $data = (string) \stream_get_contents($in, \min($limit, Client::MAX_SUBMISSION) + 1);
                if ($cl < 0) {
                    // without a length, the size is what the body holds
                    while (!\feof($in)) {
                        $chunk = \fread($in, 8192);
                        if ($chunk === false || $chunk === '') {
                            break;
                        }
                        $seen += \strlen($chunk);
                    }
                }
                \fclose($in);
            }
            $bodySize = \max($cl, $seen + \strlen($data));
            $data = (string) \substr($data, 0, $limit);
        }

        $response = [['status', (string) ($status ?: 200)], ['size', (string) $size]];

        $headers = [];
        $hasType = isset($s['HTTP_CONTENT_TYPE']);
        $hasLength = isset($s['HTTP_CONTENT_LENGTH']);
        foreach ($s as $k => $v) {
            if (\is_string($k) && \is_string($v) && \strlen($k) > 5 && \strncmp($k, 'HTTP_', 5) === 0) {
                $name = self::headerName(\substr($k, 5));
                // credential masking: the value's byte length as received
                $headers[] = [$name, $name === 'authorization' || $name === 'cookie' ? (string) \strlen($v) : $v];
            }
        }
        foreach (['CONTENT_TYPE' => $hasType, 'CONTENT_LENGTH' => $hasLength] as $k => $has) {
            if (!$has && self::serverVar($s, $k) !== '') {
                $headers[] = [self::headerName($k), $s[$k]];
            }
        }
        $fingerprint += self::fingerprint($s, $headers, $config->ja4Header, $nets);
        $traits = '';
        foreach (\array_slice($fingerprint, 0, self::TRAITS, true) as $k => $v) {
            $traits .= Pb::pair(21, (string) $k, $v);
        }
        $order = \array_keys($headers);
        \usort($order, static function ($a, $b) use ($headers) {
            return \strcmp($headers[$a][0], $headers[$b][0]) ?: $a - $b;
        });
        $sorted = [];
        foreach ($order as $i) {
            $sorted[] = $headers[$i];
        }

        $event = static function (bool $withData, string $access) use ($id, $ts, $traceId, $parentId, $sampled, $method, $template, $client,
            $principal, $request, $path, $query, $sorted, $encoding, $data, $limit, $bodySize, $response,
            $actor, $unmatched, $traits, $duration): string {
            $parts = self::part('path', false, 1, [['uri', $path]])
                . self::part('query', false, 1, self::parseQuery($query))
                . self::part('header', true, 1, $sorted)
                . self::part('body', false, $encoding, [], $withData ? $data : '', $bodySize > $limit, $bodySize)
                . self::part('response', false, 1, $response, '', false, 0, 1);
            $event = Pb::str(1, $id) . Pb::uint(2, $ts) . Pb::str(3, $traceId) . Pb::uint(5, $sampled ? 1 : 0)
                . Pb::str(6, 'http') . Pb::uint(8, (int) $unmatched)
                . $parts . Pb::str(10, $client)
                . Pb::str(11, $principal) . Pb::str(12, $request) . Pb::str(17, $actor)
                . Pb::pair(19, 'method', $method) . Pb::pair(19, 'route', $template)
                . Pb::str(20, $parentId) . $traits . Pb::uint(22, $duration)
                . ($access === '' ? '' : Pb::bytes(23, $access));
            return "\x01" . Pb::bytes(1, $event);
        };
        foreach ($access === '' ? [[true, ''], [false, '']] : [[true, $access], [true, ''], [false, '']] as $attempt) {
            $submission = $event(...$attempt);
            if (\strlen($submission) <= Client::MAX_SUBMISSION) {
                return $submission;
            }
        }
        return null;
    }

    /**
     * What the client's software shows of itself (docs/contract.md, "Client fingerprint"). The `header` part already
     * holds its user agent.
     *
     * @param array<array{string,string}> $headers as $_SERVER orders them
     * @return array<string,string>
     */
    private static function fingerprint(array $s, array $headers, string $ja4Header, array $nets): array
    {
        $out = [];
        $ja4Header = self::headerName($ja4Header);
        // nginx and Apache pass the headers to PHP-FPM as received, and PHP-FPM lists what it got last first. Other
        // servers, and those that run PHP in another way, may mix the order anew for each request.
        $reversed = \PHP_SAPI === 'fpm-fcgi' && \preg_match('~^(?:nginx/|Apache)~', self::serverVar($s, 'SERVER_SOFTWARE'));
        if ($reversed || \PHP_SAPI === 'apache2handler' || \PHP_SAPI === 'cli-server') {
            $names = [];
            foreach ($headers as [$name]) {
                if ($name !== $ja4Header && !\preg_match(self::UNSTABLE, $name)) {
                    $names[] = $name;
                }
            }
            $names = Pb::utf8(\implode(',', $reversed ? \array_reverse($names) : $names));
            if ($names !== '' && \strlen($names) <= self::TRAIT_LIMIT) {
                $out['http.headers'] = $names;
            }
        }
        if ($ja4Header !== '' && $nets) {
            $ja4 = self::serverVar($s, 'HTTP_' . \strtr($ja4Header, 'abcdefghijklmnopqrstuvwxyz-',
                'ABCDEFGHIJKLMNOPQRSTUVWXYZ_'));
            // Anybody else could claim one.
            if (\preg_match('/^[a-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}$/D', $ja4)
                && ($peer = self::parseAddr(self::serverVar($s, 'REMOTE_ADDR'))) !== null && self::trusted($peer, $nets)) {
                $out['tls.ja4'] = $ja4;
            }
        }
        return $out;
    }

    /**
     * The value of the actor key $strategy names (`client_address`, `header:NAME`, `cookie:NAME`), read from the
     * request as the server passed it, before any masking; '' for none.
     */
    private static function actor(array $s, string $strategy, string $client): string
    {
        $colon = \strpos($strategy, ':');
        $kind = $colon === false ? $strategy : \substr($strategy, 0, $colon);
        $name = $colon === false ? '' : \substr($strategy, $colon + 1);
        $token = $name !== '' && \strlen($name) <= 128
            && \preg_match('/^[!#$%&\'*+\-.^_`|~0-9A-Za-z]+$/', $name) === 1;
        if ($strategy === 'client_address') {
            return $client;
        }
        if ($kind === 'header' && $token) {
            return self::serverVar($s, 'HTTP_' . \strtr($name, 'abcdefghijklmnopqrstuvwxyz-',
                'ABCDEFGHIJKLMNOPQRSTUVWXYZ_'));
        }
        if ($kind === 'cookie' && $token) {
            return self::cookie(self::serverVar($s, 'HTTP_COOKIE'), $name);
        }
        return '';
    }

    /**
     * The value of the cookie $name in a Cookie header (Go Request.Cookie): the first valid cookie of that name, one
     * pair of surrounding double quotes removed; '' when there is none.
     */
    private static function cookie(string $header, string $name): string
    {
        foreach (\explode(';', $header) as $part) {
            $part = \trim($part, " \t\n\r\v\f");
            $eq = \strpos($part, '=');
            if (($eq === false ? $part : \substr($part, 0, $eq)) !== $name) {
                continue;
            }
            $v = $eq === false ? '' : \substr($part, $eq + 1);
            if (\strlen($v) > 1 && $v[0] === '"' && \substr($v, -1) === '"') {
                $v = \substr($v, 1, -1);
            }
            // Go validCookieValueByte
            if (\preg_match('/^[\x20\x21\x23-\x3a\x3c-\x5b\x5d-\x7e]*$/', $v) === 1) {
                return $v;
            }
        }
        return '';
    }

    /** $v as valid UTF-8 of at most ACTOR_LIMIT bytes, cut at a character boundary (Go capActor). */
    private static function capActor(string $v): string
    {
        $v = Pb::utf8($v);
        if (\strlen($v) <= self::ACTOR_LIMIT) {
            return $v;
        }
        $n = self::ACTOR_LIMIT;
        while ($n > 0 && (\ord($v[$n]) & 0xc0) === 0x80) {
            $n--;
        }
        return \substr($v, 0, $n);
    }

    private static function serverVar(array $s, string $name): string
    {
        return isset($s[$name]) && \is_string($s[$name]) ? $s[$name] : '';
    }

    /** Header names arrive as CGI variables (`X_REQUEST_ID`): lowercased, with `_` read as `-`. */
    private static function headerName(string $k): string
    {
        return \strtr($k, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ_', 'abcdefghijklmnopqrstuvwxyz-');
    }

    /** @param array<array{string,string}> $pairs */
    private static function part(string $name, bool $sourceWide, int $encoding, array $pairs, string $data = '',
        bool $truncated = false, int $size = 0, int $origin = 0): string
    {
        $p = Pb::str(1, $name) . Pb::uint(2, $sourceWide ? 1 : 0) . Pb::uint(3, $encoding);
        foreach ($pairs as [$k, $v]) {
            $p .= Pb::pair(4, $k, $v);
        }
        $p .= ($data === '' ? '' : Pb::bytes(5, $data)) . Pb::uint(6, $truncated ? 1 : 0) . Pb::uint(7, $size)
            . Pb::uint(8, $origin);
        return Pb::bytes(9, $p);
    }

    private static function uuid(): string
    {
        $u = \random_bytes(16);
        $u[6] = \chr(\ord($u[6]) & 0x0f | 0x40);
        $u[8] = \chr(\ord($u[8]) & 0x3f | 0x80);
        $h = \bin2hex($u);
        return \substr($h, 0, 8) . '-' . \substr($h, 8, 4) . '-' . \substr($h, 12, 4) . '-' . \substr($h, 16, 4)
            . '-' . \substr($h, 20);
    }

    /** Percent-decoding; `+` is a space in a query. A string with an invalid escape stays as it is. */
    private static function unescape(string $s, bool $plus): string
    {
        if (\strpos($s, '%') === false && (!$plus || \strpos($s, '+') === false)) {
            return $s;
        }
        if (\preg_match('/%(?![0-9A-Fa-f]{2})/', $s)) {
            return $s;
        }
        return $plus ? \urldecode($s) : \rawurldecode($s);
    }

    /** @return array<array{string,string}> the query's pairs in order (Go parseQuery) */
    private static function parseQuery(string $raw): array
    {
        $pairs = [];
        foreach (\explode('&', $raw) as $pair) {
            if ($pair === '') {
                continue;
            }
            $eq = \strpos($pair, '=');
            $k = $eq === false ? $pair : \substr($pair, 0, $eq);
            $v = $eq === false ? '' : \substr($pair, $eq + 1);
            $pairs[] = [self::unescape($k, true), self::unescape($v, true)];
        }
        return $pairs;
    }

    /** How the body is decoded, from its Content-Type: JSON 2, form 3, multipart 4, else 0. */
    private static function bodyEncoding(string $ct): int
    {
        $semi = \strpos($ct, ';');
        $media = \strtolower(\trim($semi === false ? $ct : \substr($ct, 0, $semi), " \t\n\r\v\f"));
        if (\strpos($media, 'json') !== false) {
            return 2;
        }
        if ($media === 'application/x-www-form-urlencoded') {
            return 3;
        }
        return \strncmp($media, 'multipart/', 10) === 0 ? 4 : 0;
    }

    /** @return array{string,string,bool} the trace id, the caller's span id and sampled flag of a valid W3C traceparent */
    private static function traceParent(string $tp): array
    {
        $f = \explode('-', \trim($tp, " \t\n\r\v\f"));
        if (\count($f) < 4 || \strlen($f[0]) !== 2 || $f[0] === 'ff' || \strlen($f[1]) !== 32
            || \strlen($f[2]) !== 16 || \strlen($f[3]) !== 2 || ($f[0] === '00' && \count($f) !== 4)) {
            return ['', '', false];
        }
        for ($i = 0; $i < 4; $i++) {
            if (\strspn($f[$i], '0123456789abcdef') !== \strlen($f[$i])) {
                return ['', '', false];
            }
        }
        if (\trim($f[1], '0') === '' || \trim($f[2], '0') === '') {
            return ['', '', false];
        }
        return [$f[1], $f[2], (\hexdec($f[3]) & 1) === 1];
    }

    /** An address as Go's netip.ParseAddr reads it (an IPv6 zone dropped): 4 or 16 bytes, or null. */
    private static function parseIp(string $s): ?string
    {
        if ($s === '' || \strlen($s) >= 256) {
            return null;
        }
        if (\strpos($s, ':') !== false) {
            $zone = \strpos($s, '%');
            if ($zone !== false) {
                if ($zone === \strlen($s) - 1) {
                    return null;
                }
                $s = \substr($s, 0, $zone);
            }
            $ok = \strspn($s, '0123456789abcdefABCDEF:.') === \strlen($s);
        } else {
            $ok = \strspn($s, '0123456789.') === \strlen($s) && \strpos($s, '.') !== false;
        }
        $b = $ok ? \inet_pton($s) : false;
        return \is_string($b) && (\strlen($b) === 4 || \strlen($b) === 16) ? $b : null;
    }

    /** An address with an optional port, optionally quoted (Go parseAddr); IPv4-mapped become IPv4. */
    private static function parseAddr(string $s): ?string
    {
        $s = \trim(\trim($s, " \t\n\r\v\f"), '"');
        $a = self::parseIp($s);
        if ($a === null) {
            $colon = \strrpos($s, ':');
            $port = $colon === false ? '' : \substr($s, $colon + 1);
            if ($port !== '' && \strspn($port, '0123456789') === \strlen($port)
                && (int) \ltrim($port, '0') <= 65535 && \strlen(\ltrim($port, '0')) <= 5) {
                $host = \substr($s, 0, $colon);
                if (\strlen($host) >= 2 && $host[0] === '[' && \substr($host, -1) === ']') {
                    $a = self::parseIp(\substr($host, 1, -1));
                    $a = $a !== null && \strlen($a) === 16 ? $a : null;
                } else {
                    $a = self::parseIp($host);
                    $a = $a !== null && \strlen($a) === 4 ? $a : null;
                }
            }
            if ($a === null && \strlen($s) >= 2 && $s[0] === '[' && \substr($s, -1) === ']') {
                $a = self::parseIp(\substr($s, 1, -1));
            }
        }
        if ($a !== null && \strlen($a) === 16 && \strncmp($a, \str_repeat("\0", 10) . "\xff\xff", 12) === 0) {
            $a = \substr($a, 12);
        }
        return $a;
    }

    /** The canonical text form (Go netip.Addr.String). */
    private static function formatIp(string $a): string
    {
        if (\strlen($a) === 4) {
            return \implode('.', \array_map('ord', \str_split($a)));
        }
        $g = \array_values(\unpack('n8', $a));
        $zs = 0;
        $ze = 0;
        for ($i = 0; $i < 8; $i++) {
            $j = $i;
            while ($j < 8 && $g[$j] === 0) {
                $j++;
            }
            if ($j - $i >= 2 && $j - $i > $ze - $zs) {
                $zs = $i;
                $ze = $j;
            }
        }
        $out = '';
        for ($i = 0; $i < 8; $i++) {
            if ($ze > $zs && $i === $zs) {
                $out .= '::';
                $i = $ze;
                if ($i >= 8) {
                    break;
                }
            } elseif ($i > 0) {
                $out .= ':';
            }
            $out .= \dechex($g[$i]);
        }
        return $out;
    }

    /**
     * @param string[] $setting
     * @return array<array{string,int}> the trusted networks: masked address, bits
     */
    private static function networks(array $setting): array
    {
        $nets = [];
        foreach ($setting as $net) {
            $net = \trim((string) $net, " \t\n\r\v\f");
            $slash = \strpos($net, '/');
            $addr = $slash === false ? $net : \substr($net, 0, $slash);
            if ($addr === '' || \strpos($addr, '%') !== false || ($a = self::parseIp($addr)) === null) {
                continue;
            }
            $max = \strlen($a) * 8;
            $bits = $max;
            if ($slash !== false) {
                $b = \substr($net, $slash + 1);
                if ($b === '' || \strlen($b) > 3 || \strspn($b, '0123456789') !== \strlen($b) || (int) $b > $max) {
                    continue;
                }
                $bits = (int) $b;
            }
            $nets[] = [self::mask($a, $bits), $bits];
        }
        return $nets;
    }

    private static function mask(string $a, int $bits): string
    {
        $out = '';
        for ($i = 0, $n = \strlen($a); $i < $n; $i++) {
            $keep = $bits - $i * 8;
            $out .= \chr(\ord($a[$i]) & ($keep >= 8 ? 0xff : ($keep <= 0 ? 0 : (0xff << (8 - $keep)) & 0xff)));
        }
        return $out;
    }

    private static function trusted(string $a, array $nets): bool
    {
        foreach ($nets as [$net, $bits]) {
            if (\strlen($net) === \strlen($a) && self::mask($a, $bits) === $net) {
                return true;
            }
        }
        return false;
    }

    /** The client: the peer, or the address its trusted proxies forwarded (Go clientAddress). */
    private static function clientAddress(array $s, array $nets): string
    {
        $a = self::parseAddr(self::serverVar($s, 'REMOTE_ADDR'));
        if ($a === null) {
            return '';
        }
        if ($nets && self::trusted($a, $nets)) {
            $forwarded = isset($s['HTTP_FORWARDED']);
            $line = $forwarded ? self::serverVar($s, 'HTTP_FORWARDED')
                : (isset($s['HTTP_X_FORWARDED_FOR']) ? self::serverVar($s, 'HTTP_X_FORWARDED_FOR') : null);
            $hops = $line === null ? [] : \explode(',', $line);
            for ($i = \count($hops) - 1; $i >= 0; $i--) {
                $hop = $forwarded ? self::forwardedFor($hops[$i]) : $hops[$i];
                $h = self::parseAddr($hop);
                if ($h === null) {
                    break;
                }
                $a = $h;
                if (!self::trusted($a, $nets)) {
                    break;
                }
            }
        }
        return self::formatIp($a);
    }

    /** The value of the last `for` parameter of a Forwarded element, or "". */
    private static function forwardedFor(string $element): string
    {
        $hop = '';
        foreach (\explode(';', $element) as $pair) {
            $pair = \trim($pair, " \t\n\r\v\f");
            $eq = \strpos($pair, '=');
            $name = $eq === false ? $pair : \substr($pair, 0, $eq);
            if (\strtolower($name) === 'for') {
                $hop = $eq === false ? '' : \substr($pair, $eq + 1);
            }
        }
        return $hop;
    }
}
