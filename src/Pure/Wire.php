<?php

declare(strict_types=1);

namespace Ember\Pure;

use UnexpectedValueException;

/** @internal Protobuf primitives for the formats the local worker consumes. */
final class Wire
{
    private static function varint(string $bytes, int &$at): int
    {
        $value = 0;
        for ($shift = 0; $shift <= 63; $shift += 7) {
            if (!isset($bytes[$at])) {
                throw new UnexpectedValueException('Truncated protobuf integer');
            }
            $b = ord($bytes[$at++]);
            if ($shift === 63 && $b > 1) {
                break;
            }
            $value |= ($b & 127) << $shift;
            if ($b < 128) {
                return $value;
            }
        }
        throw new UnexpectedValueException('Protobuf integer overflow');
    }

    /** @return \Generator<int,array{int,int,int|string}> Field number, wire type and decoded scalar. */
    public static function fields(#[\SensitiveParameter] string $bytes, int $max = 4096): \Generator
    {
        for ($at = 0, $end = strlen($bytes); $at < $end;) {
            $key = self::varint($bytes, $at);
            if (--$max < 0 || $key < 8 || $key > 0xffffffff) {
                throw new UnexpectedValueException('Invalid protobuf field or count');
            }
            $type = $key & 7;
            if ($type === 0) {
                $value = self::varint($bytes, $at);
            } else {
                $len = match ($type) {
                    1 => 8,
                    2 => self::varint($bytes, $at),
                    5 => 4,
                    default => throw new UnexpectedValueException('Unsupported protobuf type'),
                };
                if ($len < 0 || $len > $end - $at) {
                    throw new UnexpectedValueException('Truncated protobuf field');
                }
                $value = $type === 2 ? substr($bytes, $at, $len) : unpack($type === 1 ? 'P' : 'V', $bytes, $at)[1];
                $at += $len;
            }
            yield [$key >> 3, $type, $value];
        }
    }

    /** @param array<int,int> $types Expected wire types for singular fields. */
    public static function one(#[\SensitiveParameter] string $bytes, array $types, int $max = 4096): array
    {
        $out = [];
        foreach (self::fields($bytes, $max) as [$tag, $type, $value]) {
            if (!isset($types[$tag])) {
                continue;
            }
            if ($type !== $types[$tag] || isset($out[$tag])) {
                throw new UnexpectedValueException('Invalid singular protobuf field');
            }
            $out[$tag] = $value;
        }
        return $out;
    }
}
