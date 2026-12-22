<?php
/*
 * A MySQL protocol server for the vectors with `database` (runner.php), so mysqli connects without a database: it
 * numbers the connections it accepts from 1 (the id `mysqli_thread_id` reads from the handshake), accepts any user
 * with mysql_native_password, answers every command but COM_QUIT and COM_STMT_CLOSE with an OK packet, one that holds
 * `fail` with a syntax error, and serves until it is killed.
 *
 *   php -n mysql.php PORT
 */

$server = stream_socket_server('tcp://127.0.0.1:' . (int) ($argv[1] ?? 3306), $errno, $error);
if (!$server) {
    fwrite(STDERR, "mysql.php: $error\n");
    exit(1);
}
echo "listening\n";

function packet(int $seq, string $payload): string
{
    return substr(pack('V', strlen($payload)), 0, 3) . chr($seq) . $payload;
}

const OK = "\x00\x00\x00\x02\x00\x00\x00"; // no rows, no insert id, autocommit, no warnings
const PREPARED = "\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"; // statement 1, no columns, no parameters
const ERROR = "\xff\x28\x04#42000Syntax error"; // 1064
// CLIENT_LONG_PASSWORD, LONG_FLAG, CONNECT_WITH_DB, PROTOCOL_41, TRANSACTIONS, SECURE_CONNECTION, MULTI_RESULTS,
// PLUGIN_AUTH
const CAPABILITIES = 0x1 | 0x4 | 0x8 | 0x200 | 0x2000 | 0x8000 | 0x20000 | 0x80000;

$clients = []; // (int) stream => [stream, buffered input, authenticated]
$next = 1;
while (true) {
    $read = [$server];
    foreach ($clients as $c) {
        $read[] = $c[0];
    }
    $write = $except = null;
    if (stream_select($read, $write, $except, null) === false) {
        exit(1);
    }
    foreach ($read as $s) {
        if ($s === $server) {
            $conn = stream_socket_accept($server, 0);
            if (!$conn) {
                continue;
            }
            $id = $next++;
            $scramble = str_repeat('s', 20);
            fwrite($conn, packet(0, "\x0a5.7.99-ember\x00" . pack('V', $id) . substr($scramble, 0, 8) . "\x00"
                . pack('v', CAPABILITIES & 0xffff) . "\x21" . pack('v', 2) . pack('v', CAPABILITIES >> 16)
                . chr(21) . str_repeat("\x00", 10) . substr($scramble, 8) . "\x00mysql_native_password\x00"));
            $clients[(int) $conn] = [$conn, '', false];
            continue;
        }
        $id = (int) $s;
        $data = fread($s, 65536);
        if ($data === '' || $data === false) {
            fclose($s);
            unset($clients[$id]);
            continue;
        }
        $clients[$id][1] .= $data;
        while (strlen($clients[$id][1]) >= 4) {
            $len = unpack('V', substr($clients[$id][1], 0, 3) . "\x00")[1];
            if (strlen($clients[$id][1]) < 4 + $len) {
                break;
            }
            $seq = ord($clients[$id][1][3]);
            $payload = substr($clients[$id][1], 4, $len);
            $clients[$id][1] = (string) substr($clients[$id][1], 4 + $len);
            if ($clients[$id][2] && $payload === "\x01") { // COM_QUIT
                fclose($s);
                unset($clients[$id]);
                break;
            }
            // the handshake response, then any command
            $command = $clients[$id][2] ? $payload[0] : '';
            $clients[$id][2] = true;
            if ($command === "\x19") { // COM_STMT_CLOSE
                continue;
            }
            $failed = $command !== '' && strpos($payload, 'fail') !== false;
            fwrite($s, packet($seq + 1, $failed ? ERROR : ($command === "\x16" ? PREPARED : OK)));
        }
    }
}
