<?php
// A loopback edge API for support.php's Edge: registers every instance and stores the sealed captures it receives.
declare(strict_types=1);

[, $dir, $registration] = $argv;
$server = stream_socket_server('tcp://127.0.0.1:0');
echo 'http://', stream_socket_get_name($server, false), "\n";
for ($count = 0; ;) {
    $socket = @stream_socket_accept($server, 60);
    if (!$socket) {
        continue;
    }
    $request = (string) fgets($socket);
    $size = 0;
    while (($line = fgets($socket)) !== false && $line !== "\r\n") {
        if (stripos($line, 'Content-Length:') === 0) {
            $size = (int) substr($line, 15);
        }
    }
    $body = $size > 0 ? stream_get_contents($socket, $size) : '';
    $register = strpos($request, 'POST /v1/instances ') === 0;
    if (!$register && strpos($request, 'POST /v1/capture ') === 0) {
        file_put_contents($dir . '/partial', $body);
        rename($dir . '/partial', $dir . '/capture-' . $count++);
    }
    $response = $register ? base64_decode($registration) : '';
    fwrite($socket, 'HTTP/1.1 ' . ($register ? '201 Created' : '204 No Content') . "\r\nDate: "
        . gmdate('D, d M Y H:i:s \G\M\T') . "\r\nConnection: close\r\nContent-Type: application/x-protobuf\r\n"
        . ($register ? 'Content-Length: ' . strlen($response) . "\r\n" : '') . "\r\n" . $response);
    fclose($socket);
}
