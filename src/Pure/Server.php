<?php

namespace Ember\Pure;

/** @internal Canonical connection binding and OTLP server addresses (also used by PHP 7.4 clients). */
final class Server
{
    public static function normalize(string $address): ?string
    {
        if (\strlen($address) > 512) {
            return null;
        }
        if (\strncmp($address, 'unix:', 5) === 0) {
            return ($address[5] ?? '') === '/' && !\preg_match('/[\x00-\x1f\x7f]/', $address) ? $address : null;
        }
        $colon = \strrpos($address, ':');
        if (!$colon || !\preg_match('/^[1-9][0-9]{0,4}$/D', \substr($address, $colon + 1))) {
            return null;
        }
        $port = (int) \substr($address, $colon + 1);
        if ($port > 65535) {
            return null;
        }
        $host = \substr($address, 0, $colon);
        if ($host[0] === '[' && \substr($host, -1) === ']') {
            $ip = \substr($host, 1, -1);
            if (!\filter_var($ip, \FILTER_VALIDATE_IP, \FILTER_FLAG_IPV6)) {
                return null;
            }
            $packed = \inet_pton($ip);
            $host = \strncmp($packed, \str_repeat("\0", 10) . "\xff\xff", 12) === 0
                ? \inet_ntop(\substr($packed, 12)) : '[' . self::ipv6($packed) . ']';
        } elseif (!\filter_var($host, \FILTER_VALIDATE_IP, \FILTER_FLAG_IPV4)) {
            $host = \strtolower($host);
            if (\substr($host, -1) === '.') {
                $host = \substr($host, 0, -1);
            }
            if (\strlen($host) > 253 || \preg_match('/(?:^|\.)[0-9]+$/D', $host)) {
                return null;
            }
            foreach (\explode('.', $host) as $label) {
                if (!\preg_match('/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/D', $label)) {
                    return null;
                }
            }
        }
        $address = $host . ':' . $port;
        return \strlen($address) <= 512 ? $address : null;
    }

    private static function ipv6(string $packed): string
    {
        $groups = \array_values(\unpack('n8', $packed));
        $start = $end = 0;
        for ($i = 0; $i < 8; $i++) {
            $j = $i;
            while ($j < 8 && $groups[$j] === 0) {
                $j++;
            }
            if ($j - $i >= 2 && $j - $i > $end - $start) {
                [$start, $end] = [$i, $j];
            }
            $i = $j;
        }
        $hex = \array_map('dechex', $groups);
        if ($end > $start) {
            return \implode(':', \array_slice($hex, 0, $start)) . '::' . \implode(':', \array_slice($hex, $end));
        }
        return \implode(':', $hex);
    }
}
