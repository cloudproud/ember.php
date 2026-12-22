<?php
// Runs the SDK's captures against a local socket and decodes them. PHP 7.4 and later, without Composer.
declare(strict_types=1);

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
