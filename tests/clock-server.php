<?php
// Loopback enrollment endpoint for pure-platform.php. A skewed clock should prompt exactly one re-sign.
declare(strict_types=1);

use Ember\Protobuf as Pb;

require __DIR__ . '/../autoload.php';
$case = $argv[1];
$registration = '';
if ($case === 'skew') {
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 3072]);
    $registration = Pb::str(1, '018e8a56-45dd-78e1-b18b-c3d41584c76c')
        . Pb::str(2, '018e8a56-45dd-78e1-b18b-c3d41584c76b') . Pb::bytes(3, random_bytes(32))
        . Pb::str(4, openssl_pkey_get_details($key)['key']) . Pb::uint(5, 1);
}
$server = stream_socket_server('tcp://127.0.0.1:0');
echo 'http://', stream_socket_get_name($server, false), "\n";
$offset = 0;
while ($socket = stream_socket_accept($server, 10)) {
    $request = fgets($socket);
    $headers = '';
    while (($line = fgets($socket)) !== false && $line !== "\r\n") {
        $headers .= $line;
    }
    if (!preg_match('/^Content-Length: (\d+)/mi', $headers, $size)
        || !preg_match('/^Signature-Input: .*;created=(\d+)/mi', $headers, $created)
        || abs(time() + $offset - (int) $created[1]) > 5) {
        throw new RuntimeException('Unexpected request timestamp or headers');
    }
    stream_get_contents($socket, (int) $size[1]);
    $body = '';
    if (str_starts_with($request, 'POST /v1/instances ')) {
        if ($case === 'skew' && $offset !== 0) {
            $status = 201;
            $body = $registration;
        } else {
            $status = 401;
            if ($case !== 'unchanged') {
                $offset += 3600;
            }
        }
    } elseif (str_starts_with($request, 'POST /v1/capture ')) {
        $status = 204;
    } else {
        throw new RuntimeException('Unexpected endpoint');
    }
    echo $status, ' ';
    $date = gmdate('D, d M Y H:i:s \G\M\T', time() + $offset);
    fwrite($socket, "HTTP/1.1 $status Test\r\nDate: $date\r\nConnection: close\r\n"
        . "Content-Type: application/x-protobuf\r\nContent-Length: " . strlen($body) . "\r\n\r\n" . $body);
    fclose($socket);
}
