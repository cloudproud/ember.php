<?php
// proto/vectors/access.json through the pure producer, and that nothing of `access` is in what it seals.
declare(strict_types=1);

use Ember\Protobuf as Pb;
use Ember\Pure\Access;
use Ember\Pure\Hashes;
use Ember\Pure\HttpObservation;
use Ember\Pure\Producer;
use Ember\Pure\Redaction;

require __DIR__ . '/support.php';
if (isset($argv[2])) {
    require $argv[2];
}

const DID = ['DID_READ' => 1, 'DID_CREATED' => 2, 'DID_CHANGED' => 3, 'DID_DELETED' => 4];
const FORM = ['FORM_EMPTY' => 1, 'FORM_FALSE' => 2, 'FORM_TRUE' => 3, 'FORM_WORD' => 4, 'FORM_NUMBER' => 5, 'FORM_KEY' => 6,
    'FORM_SOMETHING' => 7];

/** A protojson Access, encoded. */
function access(array $access): string
{
    $cell = static fn(array $c): string => match (true) {
        isset($c['truth']) => "\x08" . chr((int) $c['truth']),
        isset($c['number']) => "\x10" . Pb::varint(((int) $c['number'] << 1) ^ ((int) $c['number'] >> 63)),
        isset($c['text']) => Pb::bytes(3, $c['text']),
        default => '',
    };
    $rows = static fn(int $tag, ?array $rows): string => $rows === null ? '' : Pb::bytes($tag,
        implode('', array_map(static fn(string $name): string => Pb::bytes(1, $name), $rows['columns'] ?? []))
        . implode('', array_map(static fn(array $c): string => Pb::bytes(2, $cell($c)), $rows['cells'] ?? [])));
    $out = $rows(1, $access['who'] ?? null);
    foreach ($access['statements'] ?? [] as $s) {
        $out .= Pb::bytes(2, Pb::str(1, $s['text'] ?? '') . Pb::uint(2, (int) ($s['mysql'] ?? false))
            . implode('', array_map(static fn(array $c): string => Pb::bytes(3, $cell($c)), $s['bound'] ?? []))
            . implode('', array_map(static fn(string $name): string => Pb::bytes(4, $name), $s['names'] ?? []))
            . Pb::uint(5, (int) ($s['count'] ?? 0)) . $rows(6, $s['rows'] ?? null));
    }
    foreach ($access['claims'] ?? [] as $c) {
        $out .= Pb::bytes(3, Pb::str(1, $c['name'] ?? '') . Pb::uint(2, (int) ($c['allowed'] ?? false)) . Pb::str(3, $c['kind'] ?? ''));
    }
    return $out . Pb::uint(4, (int) ($access['partial'] ?? false));
}

/** An encoded ObservedAccess as protojson has it, without what holds its default. */
function observed(string $bytes): array
{
    $form = array_flip(FORM);
    $numbers = static function (?string $packed): array {
        for ($out = [], $value = $shift = $i = 0; $i < strlen((string) $packed); ++$i) {
            $value |= (ord($packed[$i]) & 127) << $shift;
            [$out, $value, $shift] = ord($packed[$i]) < 128 ? [[...$out, $value], 0, 0] : [$out, $value, $shift + 7];
        }
        return $out;
    };
    $hash = static fn(string $bytes): string => sprintf('%u', unpack('P', $bytes)[1]);
    $f = fields($bytes);
    return array_filter([
        'who' => array_map(static function (string $t) use ($form, $hash): array {
            $t = fields($t);
            return ['name' => $t[1][0], 'form' => $form[$t[2][0]], 'hash' => $hash($t[3][0])];
        }, $f[1] ?? []),
        'touched' => array_map(static function (string $t) use ($form, $hash, $numbers): array {
            $t = fields($t);
            return array_filter([
                'did' => array_flip(DID)[$t[1][0]], 'kind' => $t[2][0], 'count' => sprintf('%u', $t[3][0] ?? 0), 'columns' => $t[4] ?? [],
                'given' => $t[5][0] ?? 0,
                'values' => array_map(static function (string $v) use ($form, $hash, $numbers): array {
                    $v = fields($v);
                    return array_filter(['form' => $form[$v[1][0]], 'hash' => isset($v[2]) ? $hash($v[2][0]) : null,
                        'same' => $numbers($v[3][0] ?? '')]);
                }, $t[6] ?? []),
                'cells' => $numbers($t[7][0] ?? ''), 'records' => array_map($hash, str_split($t[8][0] ?? '', 8) ?: []),
                'alone' => array_map(static fn(int $n): bool => $n === 1, $numbers($t[9][0] ?? '')),
            ], static fn($v): bool => $v && $v !== '0' && $v !== ['0' => '']);
        }, $f[2] ?? []),
        'claims' => array_map(static function (string $c): array {
            $c = fields($c);
            return array_filter(['name' => $c[1][0], 'allowed' => ($c[2][0] ?? 0) === 1, 'kind' => $c[3][0] ?? '']);
        }, $f[3] ?? []),
        'partial' => ($f[4][0] ?? 0) === 1,
    ]);
}

function sorted(array $value): array
{
    array_is_list($value) || ksort($value);
    return array_map(static fn($item) => is_array($item) ? sorted($item) : $item, $value);
}

$file = $argv[1] . '/vectors/access.json';
if (!is_file($file)) {
    echo "Skipped access vectors: $file does not exist\n";
    exit;
}
$vectors = json_decode(file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
$key = hex2bin($vectors['hash_key']);
$private = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 3072]);
$node = '018e8a56-45dd-78e1-b18b-c3d41584c76b';
$registration = Pb::str(1, '018e8a56-45dd-78e1-b18b-c3d41584c76c') . Pb::str(2, $node)
    . Pb::bytes(3, $key) . Pb::str(4, openssl_pkey_get_details($private)['key']) . Pb::uint(5, 1);
$part = static fn(string $name, array $pairs = [], int $origin = 0): string => Pb::bytes(9, Pb::str(1, $name)
    . Pb::uint(2, (int) ($name === 'header')) . Pb::uint(3, $name === 'body' ? 0 : 1)
    . implode('', array_map(static fn(array $pair): string => Pb::pair(4, ...$pair), $pairs)) . Pb::uint(8, $origin));
$event = Pb::str(1, 'e') . Pb::uint(2, 1) . Pb::str(6, 'http') . $part('path', [['uri', '/']]) . $part('query') . $part('header')
    . $part('body') . $part('response', [['status', '200'], ['size', '0']], 1) . Pb::pair(19, 'method', 'GET') . Pb::pair(19, 'route', '/');

$dropped = 0;
foreach ($vectors['vectors'] as $case) {
    $redaction = new Redaction($case['rules'] ?? '');
    $access = access($case['access']);
    $bytes = (new Access(new Hashes($key), $redaction))->observe(24, $access);
    $got = $bytes === '' ? null : observed(fields($bytes)[24][0]);
    $want = $case['observed'];
    if ($want !== null) {
        foreach ($want['touched'] ?? [] as $i => $touched) {
            foreach ($touched['values'] ?? [] as $j => $value) {
                $want['touched'][$i]['values'][$j] = array_filter($value);
            }
        }
    }
    check(($got === null ? null : sorted($got)) === ($want === null ? null : sorted($want)),
        "{$case['name']}: got " . json_encode($got) . ', want ' . json_encode($want));

    // The same event through the producer, wherever the field stands: the evidence is the event without it.
    foreach ([$event . Pb::bytes(23, $access), Pb::bytes(23, $access) . $event] as $raw) {
        $dropped = 0;
        $batch = fields((new Producer($registration, $redaction))->seal(Pb::bytes(1, Pb::bytes(1, $raw)), $dropped));
        check($dropped === 0, "{$case['name']}: dropped");
        $item = fields($batch[11][0]);
        $observation = fields($item[2][0]);
        check(isset($observation[24]) ? $bytes === Pb::bytes(24, $observation[24][0]) : $bytes === '', "{$case['name']}: observation");
        check(opened($batch, $item, $private) === $event, "{$case['name']}: evidence");
    }
}

// What the SDK sends of the same answers, without long texts and amounts, gives the same observation.
$value = static fn(array $cell): mixed => $cell['truth'] ?? $cell['text'] ?? (isset($cell['number']) ? (int) $cell['number'] : null);
$rows = static fn(?array $rows): array => empty($rows['columns']) ? [] : array_map(static fn(array $row): array
    => array_combine($rows['columns'], array_map($value, $row)), array_filter(array_chunk($rows['cells'] ?? [], count($rows['columns'])),
        static fn(array $row): bool => count($row) === count($rows['columns'])));
$sent = 0;
$same = static function (string $name, array $access, string $rules = '') use ($key, $value, $rows, &$sent): void {
    $sdk = new Ember\Access([]);
    $sdk->person($rows($access['who'] ?? null)[0] ?? null);
    foreach ($access['claims'] ?? [] as $claim) {
        $sdk->claim($claim['name'] ?? '', $claim['allowed'] ?? false, $claim['kind'] ?? '');
    }
    foreach ($access['statements'] ?? [] as $s) {
        $bound = array_map($value, $s['bound'] ?? []);
        $at = $sdk->statement($s['text'] ?? '', $s['mysql'] ?? false, isset($s['names']) ? array_combine($s['names'], $bound) : $bound,
            (int) ($s['count'] ?? 0));
        foreach ($at === null ? [] : $rows($s['rows'] ?? null) as $row) {
            $sdk->row($at, $row);
        }
    }
    $observe = static fn(string $bytes): string => (new Access(new Hashes($key), new Redaction($rules)))->observe(24, $bytes);
    $got = $observe($sdk->encode());
    check($got === $observe(access($access)), "$name: another observation of what the SDK sends");
    ++$sent;
};
foreach ($vectors['vectors'] as $case) {
    $access = $case['access'];
    $columns = array_merge([$access['who']['columns'] ?? []], array_map(static fn(array $s): array => $s['rows']['columns'] ?? [], $access['statements'] ?? []));
    // Not what PHP can hold: two columns of one name. Nor what the SDK leaves out itself: more than fits, and claims made twice.
    if (!empty($access['partial']) || array_filter($columns, static fn(array $names): bool => count($names) !== count(array_unique($names)))
        || count($access['statements'] ?? []) > 48 || count($access['claims'] ?? []) > 32) {
        continue;
    }
    $same($case['name'], $access, $case['rules'] ?? '');
}
$long = str_repeat("It''s long. ", 20);
$texts = ["'$long'", "'" . str_repeat('7', 65) . "'", "'" . str_repeat('7', 18) . "'", "'draft'", "'12.50'", '12.50', "E'\\'$long'", "E'\\u0064raft'", "'" . str_repeat('\\d', 60) . "'",
    "\$\$$long\$\$", "\$a\$draft\$a\$", '"' . $long . '"', "x'" . str_repeat('41', 40) . "'", "N'$long'", "/* ' */ '$long'", "/*! '$long' */", "'it\\'s $long'",
    "'" . str_repeat('\\a', 40) . "7\\7\\7'", "E'" . str_repeat('\\x61', 20) . "123'", "'no end $long", "'a' /* no end '$long'"];
foreach ($texts as $text) {
    foreach ([true, false] as $mysql) {
        foreach (["update letters set state = $text, body = '$long' where id = 5 and kind = $text", "insert into letters (id, state, body) values (5, $text, '$long'), (6, 'sent', $text)",
            "select * from letters where state = $text and kind in ('b', $text) and body <> '$long' and doctor = 7"] as $sql) {
            $same($sql, ['who' => ['columns' => ['id', 'fee'], 'cells' => [['number' => '7'], ['text' => '12.50']]], 'statements' => [
                ['text' => $sql, 'mysql' => $mysql, 'count' => '1', 'bound' => [['text' => '-3.10']], 'rows' => ['columns' => ['id', 'fee', 'at', 'state', 'name', 'doctor'],
                    'cells' => [['text' => '5'], ['text' => '12.50'], ['text' => '2026-12-31'], ['text' => 'draft'], ['text' => 'Jansen'], ['text' => '7']]]]]]);
        }
    }
}
echo "Verified $sent observations of what the SDK sends\n";

/** What one sealed event holds. */
function opened(array $batch, array $item, OpenSSLAsymmetricKey $private): string
{
    if (PHP_VERSION_ID >= 80500) {
        openssl_private_decrypt($batch[10][0], $data, $private, OPENSSL_PKCS1_OAEP_PADDING, 'sha256');
    } else {
        openssl_pkey_export($private, $pem);
        $data = phpseclib3\Crypt\RSA::loadPrivateKey($pem)->withPadding(phpseclib3\Crypt\RSA::ENCRYPTION_OAEP)
            ->withHash('sha256')->withMGFHash('sha256')->decrypt($batch[10][0]);
    }
    $n = pack('N', $item[1][0] ?? 0);
    $cipher = $item[4][0];
    return openssl_decrypt(substr($cipher, 0, -16), 'aes-256-gcm', hash_hkdf('sha256', $data, 32, 'ember/v1/seal/item' . $n),
        OPENSSL_RAW_DATA, str_repeat("\0", 12), substr($cipher, -16), $batch[3][0] . $batch[8][0] . $n);
}

// Text that is no UTF-8 makes the runtime refuse the event, and so here.
$dropped = 0;
(new Producer($registration))->seal(Pb::bytes(1, Pb::bytes(1, $event . Pb::bytes(23, Pb::bytes(1, Pb::bytes(1, "\xff"))))), $dropped);
check($dropped === 1, 'Invalid text accepted');
echo 'Verified ', count($vectors['vectors']), ' access vectors on PHP ', PHP_VERSION, " and their evidence\n";
