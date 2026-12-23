<?php
// Runs the SDK's captures against a local socket and decodes them. PHP 7.4 and later, without Composer.
declare(strict_types=1);

use Ember\Protobuf as Pb;

require_once __DIR__ . '/../autoload.php';

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

/** A message's fields by number, each a list of its values: ints and strings. */
function fields(string $bytes): array
{
    $varint = static function () use ($bytes, &$at): int {
        for ($value = $shift = 0; ; $shift += 7) {
            $byte = ord($bytes[$at++]);
            $value |= ($byte & 127) << $shift;
            if ($byte < 128) {
                return $value;
            }
        }
    };
    $out = [];
    for ($at = 0; $at < strlen($bytes);) {
        $key = $varint();
        $type = $key & 7;
        if ($type === 0) {
            $value = $varint();
        } else {
            $size = $type === 2 ? $varint() : ($type === 1 ? 8 : 4);
            $value = substr($bytes, $at, $size);
            check(strlen($value) === $size, 'Truncated protobuf');
            $at += $size;
        }
        $out[$key >> 3][] = $value;
    }
    return $out;
}

/** The spans of an encoded ExportTraceServiceRequest, in order. */
function spans(string $otlp): array
{
    $spans = [];
    foreach (fields($otlp)[1] ?? [] as $resource) {
        foreach (fields($resource)[2] ?? [] as $scope) {
            foreach (fields($scope)[2] ?? [] as $bytes) {
                $span = fields($bytes);
                $attributes = [];
                foreach ($span[9] ?? [] as $pair) {
                    [$key, $value] = [fields($pair)[1][0], fields(fields($pair)[2][0])];
                    $attributes[$key] = $value[1][0] ?? $value[3][0] ?? null;
                }
                $spans[] = ['trace' => bin2hex($span[1][0]), 'id' => bin2hex($span[2][0]),
                    'parent' => bin2hex($span[4][0] ?? ''), 'name' => $span[5][0], 'kind' => $span[6][0],
                    'status' => fields($span[15][0] ?? '')[3][0] ?? 0, 'attributes' => $attributes];
            }
        }
    }
    return $spans;
}

/** One span without a parent, every other below it. */
function root(array $spans): array
{
    $roots = array_values(array_filter($spans, static function ($span) {
        return $span['parent'] === '';
    }));
    check(count($roots) === 1, count($roots) . ' roots');
    return $roots[0];
}

/** The agent socket of one test. */
final class Agent
{
    /** @var string */
    public $path;
    /** @var resource */
    private $socket;

    public function __construct()
    {
        $this->path = sys_get_temp_dir() . '/ember-' . bin2hex(random_bytes(8));
        $this->socket = stream_socket_server('udg://' . $this->path, $errno, $error, STREAM_SERVER_BIND);
        check((bool) $this->socket, "Cannot listen: $error");
    }

    public function __destruct()
    {
        fclose($this->socket);
        unlink($this->path);
    }

    /** One request or job up to its END signal: its `http` events, spans and database connections. */
    public function capture(): array
    {
        $out = ['request' => null, 'events' => [], 'spans' => [], 'connections' => []];
        while (true) {
            $read = [$this->socket];
            $none = null;
            check(stream_select($read, $none, $none, 5) === 1, 'The request never ended');
            $bytes = stream_socket_recvfrom($this->socket, 196609);
            check($bytes[0] === "\x01" && strlen($bytes) <= 196608, 'Invalid submission');
            $submission = fields(substr($bytes, 1));
            if (isset($submission[3])) {
                $signal = fields($submission[3][0]);
                $out['request'] = $out['request'] ?? $signal[2][0];
                check($signal[2][0] === $out['request'], 'Signal of another request');
                if ($signal[1][0] === 2) {
                    return $out;
                }
                if ($signal[1][0] === 3) {
                    $out['connections'][] = $signal[4][0];
                }
            } elseif (isset($submission[4])) {
                $out['spans'] = array_merge($out['spans'], spans($submission[4][0]));
            } else {
                $out['events'][] = $submission[1][0];
            }
        }
    }
}

/** PHP's own web server: a full request lifecycle, shutdown and fatal errors included. */
final class Server
{
    /** @var string */
    public $root;
    /** @var string */
    private $address;
    /** @var resource */
    private $process;

    /** @param array<string,string> $ini settings besides the SDK as auto_prepend_file */
    public function __construct(Agent $agent, array $ini = [])
    {
        $this->root = sys_get_temp_dir() . '/ember-web-' . bin2hex(random_bytes(8));
        mkdir($this->root);
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        $this->address = stream_socket_get_name($probe, false);
        fclose($probe);
        $command = [PHP_BINARY];
        foreach ($ini + ['ember.socket' => $agent->path, 'auto_prepend_file' => __DIR__ . '/../bootstrap.php',
            'display_errors' => '0', 'log_errors' => '0', 'memory_limit' => '32M'] as $key => $value) {
            array_push($command, '-d', $key . '="' . $value . '"');
        }
        array_push($command, '-S', $this->address, '-t', $this->root);
        $this->process = proc_open($command, [2 => ['file', '/dev/null', 'w']], $pipes);
        for ($i = 0; $i < 100 && !($up = @stream_socket_client('tcp://' . $this->address)); ++$i) {
            usleep(20000);
        }
        check((bool) $up, 'The web server did not start');
        fclose($up);
    }

    public function __destruct()
    {
        proc_terminate($this->process);
        proc_close($this->process);
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($this->root, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST) as $path => $file) {
            $file->isDir() ? rmdir($path) : unlink($path);
        }
        rmdir($this->root);
    }

    /** Sends a raw request and waits for the whole response. @return string the status code */
    public function send(string $request): string
    {
        $client = stream_socket_client('tcp://' . $this->address);
        fwrite($client, $request);
        $response = (string) stream_get_contents($client);
        fclose($client);
        check(preg_match('~^HTTP/1\.\d (\d{3})~', $response, $m) === 1, 'No response');
        return $m[1];
    }

    public function run(string $code, string $target = '/index.php'): string
    {
        file_put_contents($this->root . '/index.php', '<?php ' . $code);
        return $this->send("GET $target HTTP/1.0\r\nHost: shop.test\r\n\r\n");
    }
}

/** A loopback edge API that holds the sealing key, so a test can read the evidence a producer sent. */
final class Edge
{
    /** @var string */
    public $keyFile;
    /** @var string */
    private $dir;
    /** @var resource */
    private $process;
    /** @var string */
    private $private;

    public function __construct()
    {
        $this->dir = sys_get_temp_dir() . '/ember-edge-' . bin2hex(random_bytes(8));
        mkdir($this->dir, 0700);
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 3072]);
        openssl_pkey_export($key, $this->private);
        $registration = Pb::str(1, '018e8a56-45dd-78e1-b18b-c3d41584c76c') . Pb::str(2, '018e8a56-45dd-78e1-b18b-c3d41584c76b')
            . Pb::bytes(3, random_bytes(32)) . Pb::str(4, openssl_pkey_get_details($key)['key']) . Pb::uint(5, 1);
        $this->process = proc_open([PHP_BINARY, __DIR__ . '/edge-server.php', $this->dir, base64_encode($registration)],
            [1 => ['pipe', 'w']], $pipes);
        $wire = Pb::str(1, trim(fgets($pipes[1]))) . Pb::bytes(2, random_bytes(16)) . Pb::bytes(3, random_bytes(32));
        $this->keyFile = $this->dir . '/key';
        file_put_contents($this->keyFile, 'emberkey1_' . sodium_bin2base64($wire . hash('crc32b', $wire, true),
            SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING));
    }

    public function __destruct()
    {
        proc_terminate($this->process);
        proc_close($this->process);
        array_map('unlink', glob($this->dir . '/*'));
        rmdir($this->dir);
    }

    /** The opened evidence received since the last call, in order; waits up to $wait seconds for $count items. */
    public function evidence(int $count, float $wait = 10): array
    {
        $out = [];
        for ($until = microtime(true) + $wait; count($out) < $count && microtime(true) < $until; usleep(20000)) {
            foreach (glob($this->dir . '/capture-*') as $file) {
                $out = array_merge($out, $this->open(file_get_contents($file)));
                unlink($file);
            }
        }
        return $out;
    }

    /** The events and spans of an encoded SealedBatch. */
    private function open(string $bytes): array
    {
        $batch = fields(strncmp($bytes, "\x1f\x8b", 2) === 0 ? gzdecode($bytes) : $bytes); // the native library compresses
        openssl_private_decrypt($batch[10][0], $block, $this->private, OPENSSL_NO_PADDING);
        // RSA-OAEP with SHA-256, which PHP before 8.5 cannot select.
        $mask = static function (string $seed, int $length): string {
            for ($out = '', $i = 0; strlen($out) < $length; ++$i) {
                $out .= hash('sha256', $seed . pack('N', $i), true);
            }
            return substr($out, 0, $length);
        };
        $data = substr($block, 33);
        $seed = substr($block, 1, 32) ^ $mask($data, 32);
        $dataKey = substr($data ^ $mask($seed, strlen($data)), -32);
        $out = [];
        foreach ([11 => 4, 12 => 5] as $list => $sealed) {
            foreach ($batch[$list] ?? [] as $item) {
                $item = fields($item);
                $n = pack('N', $item[1][0] ?? 0);
                $plain = openssl_decrypt(substr($item[$sealed][0], 0, -16), 'aes-256-gcm',
                    hash_hkdf('sha256', $dataKey, 32, 'ember/v1/seal/item' . $n), OPENSSL_RAW_DATA, str_repeat("\0", 12),
                    substr($item[$sealed][0], -16), $batch[3][0] . $batch[8][0] . $n);
                check($plain !== false, 'Cannot open the evidence');
                $out[] = $plain;
            }
        }
        return $out;
    }
}
