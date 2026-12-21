<?php
// CLI only: compare edge-core via FFI, the Go SDK's WASI reactor and an independent PHP implementation.
// This measures synchronous sealing, not the production sender's non-blocking enqueue or network delivery.
declare(strict_types=1);

use Ember\Config;
use Ember\Http;
use Ember\Protobuf as Pb;
use Ember\Pure\Producer;
use Ember\V1\CaptureBatch;
use Ember\V1\SealedBatch;

[$script, $mode, $dir, $tmp, $runtime, $suite] = $argv;
$library = $runtime . '/libedge_core-linux-amd64.so';
$loader = require $dir . '/vendor/autoload.php';
$loader->addPsr4('', $dir . '/proto');
require __DIR__ . '/../autoload.php';
define('CORE', $runtime . '/edge_core.wasm');
define('VECTORS', $runtime . '/proto/vectors');
const NODE = '018e8a56-45dd-78e1-b18b-c3d41584c76b';

// wasm-php's bundled WASI adapter binds memory only inside _start. This is a reactor:
// expose just its six imports, with real entropy, real time and no access to the host environment.
function reactor(?string $compiled): Wasm\Module
{
    $imports = ['wasi_snapshot_preview1' => [
        'random_get' => static function (int $offset, int $len) use (&$memory): int {
            $memory->write($offset, random_bytes($len));
            return 0;
        },
        'clock_time_get' => static function (int $clock, int $precision, int $offset) use (&$memory): int {
            if ($clock !== 0 && $clock !== 1) {
                return 28; // EINVAL
            }
            $memory->write($offset, pack('P', $clock ? hrtime(true) : (int) (microtime(true) * 1e9)));
            return 0;
        },
        'environ_sizes_get' => static function (int $count, int $len) use (&$memory): int {
            $memory->write($count, pack('V', 0));
            $memory->write($len, pack('V', 0));
            return 0;
        },
        'environ_get' => static fn() => 0, // empty environment
        'fd_write' => static fn() => 8, // EBADF: no open descriptors
        'proc_exit' => static fn() => throw new RuntimeException('WASI guest exited'),
    ]];
    $module = $compiled === null ? (new Wasm\Runtime())->load(CORE, $imports) : (require $compiled)($imports);
    $memory = $module->memory();
    $module->invoke('_initialize');
    return $module;
}

// ember_service_new and ember_service_seal take ownership of the input buffer.
function input(Wasm\Module $module, string $raw): int
{
    $offset = $module->invoke('ember_alloc', [strlen($raw)]);
    if (!$offset) {
        throw new RuntimeException('Guest allocation failed');
    }
    $module->memory()->write($offset, $raw);
    return $offset;
}

function wasmProducer(Wasm\Module $module, string $registration): array
{
    $p = $module->invoke('ember_service_new', [input($module, $registration), strlen($registration)]);
    if (!$p) {
        throw new RuntimeException('Guest registration failed');
    }
    $seal = static function (string $batch) use ($module, $p): string {
        $result = $module->invoke('ember_service_seal', [$p, input($module, $batch), strlen($batch)]);
        if (!$result) {
            throw new RuntimeException('Guest sealing failed');
        }
        $offset = $result & 0xffffffff;
        $len = $result >> 32;
        try {
            return $module->memory()->read($offset, $len);
        } finally {
            $module->invoke('ember_bytes_free', [$offset, $len]);
        }
    };
    return [$seal, static fn() => $module->invoke('ember_producer_free', [$p])];
}

function nativeProducer(FFI $ffi, string $registration): array
{
    $p = $ffi->ember_producer_new($registration, strlen($registration), 'service');
    if (!$p) {
        throw new RuntimeException('Native registration failed');
    }
    $out = $ffi->new('char *');
    $len = $ffi->new('size_t');
    $seal = static function (string $batch) use ($ffi, $p, $out, $len): string {
        if (!$ffi->ember_producer_seal($p, $batch, strlen($batch), FFI::addr($out), FFI::addr($len))) {
            throw new RuntimeException('Native sealing failed');
        }
        try {
            return FFI::string($out, $len->cdata);
        } finally {
            $ffi->ember_bytes_free($out, $len->cdata);
        }
    };
    return [$seal, static fn() => $ffi->ember_producer_free($p)];
}

// Build real SDK events before timing. Submission.event and Capture.event are both field 1.
function workload(int $count, bool $form): string
{
    $batch = '';
    for ($i = 1; $i <= $count; ++$i) {
        $submission = Http::submission([
            'REQUEST_METHOD' => $form ? 'POST' : 'GET',
            'REQUEST_URI' => $form ? '/posts/42?tag=1&tag=2&rating=-1.25' : "/shop/cart?item=$i&q=private-query",
            'SCRIPT_NAME' => $form ? '' : '/index.php', 'REQUEST_TIME_FLOAT' => 1797811200.125,
            'REMOTE_ADDR' => '192.0.2.1', 'HTTP_ACCEPT' => 'application/json', 'HTTP_HOST' => 'shop.example',
            'HTTP_X_REQUEST_ID' => "order-$i", 'HTTP_USER_AGENT' => 'Ember benchmark', 'HTTP_COOKIE' => 'session=abc',
        ] + ($form ? ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'] : []),
            new Config(), sprintf('%032x', $i), 'private-principal', $form ? 'private-actor' : null, 512);
        $batch .= Pb::bytes(1, substr($submission, 1));
    }
    if (!$form) {
        return $batch;
    }
    // CLI has no php://input. Supply a synthetic form in the SDK's existing body part.
    $raw = new CaptureBatch();
    $raw->mergeFromString($batch);
    $data = http_build_query(['title' => 'Café', 'pwd' => 'private-password', 'content' => str_repeat('Text 123. ', 100)]);
    foreach ($raw->getItems()[0]->getEvent()->getParts() as $part) {
        if ($part->getName() === 'body') {
            $part->setData($data)->setSize(strlen($data));
        }
    }
    return $raw->serializeToString();
}

// Outside the timed region: verify that nothing was dropped, identities are redacted and the
// original events actually open under a fresh ephemeral test key. Never print the registration or keys.
function verify(string $wire, CaptureBatch $raw, OpenSSLAsymmetricKey $key): SealedBatch
{
    $batch = new SealedBatch();
    $batch->mergeFromString($wire);
    if ($batch->getDropped() || count($batch->getEvents()) !== count($raw->getItems())
        || $batch->getNode() !== hex2bin(str_replace('-', '', NODE)) || strlen($batch->getSealId()) !== 16
        || str_contains($wire, 'private-')
        || !openssl_private_decrypt($batch->getWrappedKey(), $dataKey, $key, OPENSSL_PKCS1_OAEP_PADDING, 'sha256')) {
        throw new RuntimeException('Invalid envelope');
    }
    foreach ($batch->getEvents() as $i => $event) {
        $ordinal = pack('N', $i);
        $itemKey = hash_hkdf('sha256', $dataKey, 32, 'ember/v1/seal/item' . $ordinal);
        $sealed = $event->getSealed();
        $opened = openssl_decrypt(substr($sealed, 0, -16), 'aes-256-gcm', $itemKey, OPENSSL_RAW_DATA,
            str_repeat("\0", 12), substr($sealed, -16), $batch->getNode() . $batch->getSealId() . $ordinal);
        $obs = $event->getObservation();
        if ($opened !== $raw->getItems()[$i]->getEvent()->serializeToString() || $event->getOrdinal() !== $i
            || $obs->getSource() !== 'http' || strlen($obs->getPrincipalHash()) !== 32) {
            throw new RuntimeException('Incorrect observation or evidence');
        }
    }
    return $batch;
}

// Compare every deterministic wire field, excluding only the independently verified randomized ciphertexts.
function visible(SealedBatch $batch): string
{
    $batch->setSealId('')->setWrappedKey('');
    foreach ($batch->getEvents() as $event) {
        $event->setSealed('');
    }
    return $batch->serializeToString();
}

function milliseconds(int $start): float
{
    return (hrtime(true) - $start) / 1e6;
}

$compiled = $tmp . '/core.php';
if ($mode === 'compile') {
    $start = hrtime(true);
    (new Wasm\Compiler(new Wasm\CompilerConfig()))->transpile(CORE, $compiled);
    printf("AOT compile %.2f ms, %.2f MiB generated, peak RSS %.1f MiB\n", milliseconds($start),
        filesize($compiled) / 1048576, getrusage()['ru_maxrss'] / 1024);
    exit;
}
$opcache = function_exists('opcache_get_status') ? opcache_get_status(false) : false;
printf("%s: OPcache %s, JIT %s, FFI %s\n", $mode, $opcache ? 'on' : 'off',
    ($opcache['jit']['on'] ?? false) ? 'on' : 'off', extension_loaded('ffi') ? 'loaded' : 'absent');

$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 3072]);
$registration = Pb::str(1, '018e8a56-45dd-78e1-b18b-c3d41584c76c') . Pb::str(2, NODE) . Pb::bytes(3, random_bytes(32))
    . Pb::str(4, openssl_pkey_get_details($key)['key']) . Pb::uint(5, 1);
$start = hrtime(true);
$engine = match ($mode) {
    'php' => class_exists(Producer::class),
    'native', 'parity' => FFI::cdef('void *ember_producer_new(const char *, size_t, const char *);
        int ember_producer_seal(void *, const char *, size_t, char **, size_t *);
        void ember_producer_free(void *); void ember_bytes_free(char *, size_t);', $library),
    'interpreter' => reactor(null),
    'compiled' => reactor($compiled),
};
$load = milliseconds($start);
$start = hrtime(true);
[$seal, $close] = match ($mode) {
    'php' => [(new Producer($registration))->seal(...), null],
    'native', 'parity' => nativeProducer($engine, $registration),
    default => wasmProducer($engine, $registration),
};
printf("%s PHP %s: load %.3f ms, register %.3f ms\n", $mode, PHP_VERSION, $load, milliseconds($start));
if ($mode === 'parity') {
    $php = new Producer($registration);
    require __DIR__ . '/pure-vectors.php';
}
$cases = $suite === 'bench-php' ? [1, 8, 64, 'form'] : [1, 8];
try {
    foreach ($cases as $case) {
        $count = $case === 'form' ? 1 : $case;
        $label = $case === 'form' ? 'POST form' : "GET x$count";
        $batch = workload($count, $case === 'form');
        $raw = new CaptureBatch();
        $raw->mergeFromString($batch);
        if ($raw->serializeToString() !== $batch || count($raw->getItems()) !== $count) {
            throw new RuntimeException('Expected canonical SDK captures');
        }
        if ($mode === 'parity') {
            $reference = verify($seal($batch), $raw, $key);
            $candidate = verify($php->seal($batch), $raw, $key);
            if (visible($candidate) !== visible($reference)) {
                throw new RuntimeException("Rust/PHP mismatch: $label");
            }
            printf("Verified %s: matching Rust observations and authenticated evidence\n", $label);
            continue;
        }
        $start = hrtime(true);
        $wire = $seal($batch);
        $first = milliseconds($start);
        verify($wire, $raw, $key);
        $times = [];
        $n = match ($mode) {
            'native', 'php' => $count === 64 ? 11 : 101,
            'compiled' => 7,
            'interpreter' => 3,
        };
        for ($i = 0; $i < $n; ++$i) {
            $start = hrtime(true);
            $wire = $seal($batch);
            $times[] = milliseconds($start);
            verify($wire, $raw, $key);
        }
        sort($times);
        $median = $times[intdiv($n, 2)];
        printf("%s %s (%d bytes): first %.3f ms, warm n=%d median/p95 %.3f/%.3f ms, %.1f events/s, peak RSS %.1f MiB, PHP peak %.1f MiB\n",
            $mode, $label, strlen($batch), $first, $n, $median, $times[(int) ceil(0.95 * $n) - 1], 1000 * $count / $median,
            getrusage()['ru_maxrss'] / 1024, memory_get_peak_usage(true) / 1048576);
    }
} finally {
    if ($close !== null) {
        $close();
    }
}
