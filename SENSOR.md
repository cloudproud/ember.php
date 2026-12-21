# PHP sensor

Captures what PHP does. Run it standalone, or send submissions to a local Ember host agent:

- **`http`**: every request PHP serves, named by the script that ran (`POST /login.php`, `GET /index.php`), with
  its path, query, headers, body (up to 64 KiB) and response status and size. A script an attacker placed and
  requested, such as a web shell in an uploads directory, is an operation the profile has never seen.
- **`php`** (extension only): calls that run commands (`exec`, `system`, `proc_open`, …), write files
  (`file_put_contents`, `move_uploaded_file`, …), open connections (`fsockopen`, `curl_exec`, URLs), `eval`, and
  files PHP compiles (new or changed code), each with the request and file that made the call.

Each request gets a private Ember trace ID shared by all its events. The sensor also signals when each
request starts and ends, so Ember can attach the request's span exports to it, and which database connections
it opens through mysqli or pgsql (the server's id of the connection and the server it reached), so a database
sensor's statements join the request. The values of the `Authorization` and `Cookie` headers are replaced by their
length before anything leaves PHP. A service can name an actor key (["Actor key"](#actor-key)); its raw value travels with
every event of the request to the local producer, which replaces it with a keyed hash.

The producer (the shared library, scheduled PHP worker or host agent) extracts observations, hashes and seals
evidence locally and sends signed batches. The PHP request never waits for delivery. If the local queue is full
or unavailable, the sensor counts the drop without changing the response.

Two integrations, each with a choice of transport:

| integration | install | captures | use when |
|---|---|---|---|
| extension `ember.so` | one line in `php.ini` | `http` and `php` | you can add an extension (recommended) |
| SDK (`sdk/`, Composer package `cloudproud/ember.php`) | `composer require`, or `auto_prepend_file` | `http`, spans | you want spans or cannot install the PHP extension |

The SDK also exports spans (its own tracer, or OpenTelemetry's through its exporter) and works beside the extension:
with `ember.so` loaded it leaves `http` and the signals to the extension and only exports spans, in the extension's
private trace, through the extension's transport (`ember_export_traces()`). In this combination configure delivery
on the extension; the SDK needs no FFI access.

## Build

`ember.so` must be built for the PHP that loads it (minor version, thread safety, C library). Build it against the
image your sites run:

```shell
make build PHP_IMAGE=php:8.3-apache   # → data/php/php-8.3-apache/{ember.so,libember_native.so,sdk/}
```

Docker targets Linux AMD64, including on arm64 hosts with emulation. Without Docker, on Linux AMD64
with PHP development files (`php-dev`, `php8.3-dev`), install the pinned runtime and build the extension:

```shell
make runtime   # data/runtime/libember_native-linux-amd64.so
cd ext && phpize && ./configure && make  # → modules/ember.so
```

Supported: PHP 8.1 to 8.4, non-thread-safe builds with glibc (the official Debian-based images, distribution
packages, mod_php and PHP-FPM).

## Install

### Standalone (no agent)

Install `libember_native.so` and either `ember.so` or `sdk/` under `/opt/ember`. Make the code and library
root-owned and read-only to PHP. Mount a connection key authorized for the service node **outside the document
root**, for example `/run/secrets/ember.key`, readable only by the worker account. Use a separate PHP deployment
per service: the extension loads its library at startup and the worker reads the key after forking. Code running
as that worker has the same access to the key. If that is inappropriate, keep the key in the agent instead.
Allow the worker to reach the edge API in the key over HTTPS. New keys default to `https://edge.lab.ember.cloudproud.io`.

Configure the **startup** `php.ini` (not a per-pool or virtual host override) and restart the workers:

```ini
extension=/opt/ember/ember.so
ember.key_file=/run/secrets/ember.key
ember.node=blog
; ember.native_library=/opt/ember/libember_native.so
```

For SDK-only standalone, replace `extension=/opt/ember/ember.so` with
`auto_prepend_file=/opt/ember/sdk/bootstrap.php`, or start the SDK from Composer (below). Install `ext-ffi` and
allow `FFI::cdef` (`ffi.enable=true`). This grants native code execution to PHP scripts; use it only in an
isolated, trusted service. If FFI is unavailable or restricted, choose the extension or the agent.

Setting either `ember.key_file` or `ember.node` selects standalone. Both are required. The key and library paths
must be absolute. Incomplete settings, a missing library, disabled FFI or a failed enrollment **never** redirect
raw submissions to a socket. A background sender per worker handles key loading, enrollment and delivery. The
SDK borrows the native sender across requests; neither integration waits for a flush at request end. Normal process
shutdown allows a bounded flush; forced termination can lose pending submissions. Restart workers after key changes.

### Via the agent (default)

1. Configure the service in the agent (`[[service]]` with its own `socket_dir`, for example `/srv/ember/blog`).
2. Put `ember.so` (or the SDK's `sdk/` directory) on the host, for example in `/opt/ember/`.
3. Add an ini file, for example `/opt/ember/zz-ember.ini`:

   ```ini
   extension=/opt/ember/ember.so
   ; or, without the extension: auto_prepend_file=/opt/ember/sdk/bootstrap.php
   ember.socket=/run/ember/ember.sock       ; the default
   ; ember.trusted_proxies=10.0.0.0/8     ; only if a reverse proxy sets X-Forwarded-For or Forwarded
   ; ember.capture_limit=65536            ; body bytes captured per request
   ; ember.actor=cookie:session_id        ; the actor key (see "Actor key"); none by default
   ; ember.cli=1                          ; also watch functions in command-line PHP (cron, workers)
   ; ember.read_provenance=1              ; observe selected local reads in HTTP requests (extension only)
   ```

4. Mount the service's socket directory, the binary and the ini into its container, and restart it:

   ```shell
   docker run … \
     -v /srv/ember/blog:/run/ember \
     -v /opt/ember:/opt/ember:ro \
     -v /opt/ember/zz-ember.ini:/usr/local/etc/php/conf.d/zz-ember.ini:ro \
     php:8.3-apache
   ```

   In Docker Compose, the same as `volumes:` of the site's service. Without containers, put the ini in PHP's
   `conf.d` (`php --ini` lists it) and give each PHP-FPM pool its own `ember.socket` and socket directory.

Mount a socket directory into one site only: whoever can write to it submits as that service.

### Behind a reverse proxy

With Traefik, nginx or a load balancer in front, PHP sees the proxy as the client. Set `ember.trusted_proxies` to
the proxy's network so the client address comes from `X-Forwarded-For` (or `Forwarded`); for Docker networks that
is usually `172.16.0.0/12` or `10.0.0.0/8`. Only list networks no client can send from.

### Actor key

`ember.actor` names what identifies who acts in this service, so the platform can tie an actor's requests
together by its keyed hash:

- `client_address`: the client address (after `ember.trusted_proxies`);
- `header:NAME`: the value of request header `NAME` (`header:X-Api-Key`);
- `cookie:NAME`: the value of cookie `NAME` (`cookie:session_id`);
- empty (the default): none.

Header and cookie values are read as received, before the `Authorization` and `Cookie` headers are masked: the raw
value goes into the event's `actor` field, which the local producer hashes. Values longer than 256 bytes
are cut at a UTF-8 boundary. An invalid setting is logged to the server's error log and reads none. For a value the
service knows only after authenticating, such as a token claim, call `ember_set_actor()` (["Use from your
code"](#use-from-your-code-optional)); it replaces what `ember.actor` read for the request.

### Settings are system settings

They are read from `php.ini` (the extension also honors the server's `php_admin_value` for settings other than
standalone delivery and the startup-only hooks below). `.htaccess` and
`ini_set()` cannot change them, so a site cannot switch the extension off. The SDK, loaded through
`auto_prepend_file` or by the service's code, can be switched off by a site that controls `.htaccess` under mod_php or
its own code: prefer the extension.

### Optional local read observations

Set `ember.read_provenance=1` in the extension's **startup** `php.ini` and restart the workers. It is off by
default. A pool or virtual host override alone cannot install the opcode hooks. They add work to concatenations,
assignments and argument passing across the process; measure this on your workload. Use with JIT disabled.
If another extension already owns one of the hooks or the startup configuration indicates a possible JIT, the
sensor skips the hooks rather than displacing them. Other opcode instrumentation is not supported.

For HTTP requests, the extension can observe a PHP literal absolute directory ending in `/` concatenated with
a string object from PHP's original top-level GET array. When the same result object reaches a local
`file_get_contents`, it reports the calling site, whether the spelling stayed under that prefix and whether
the function returned a string (even an empty one), returned `false` or had an unknown outcome. It sends
neither the target path nor the input in this observation. Existing HTTP capture and URL events are unchanged.

This is a **lexical** comparison only: `.` and `..` are normalized by component, without any extra filesystem
lookup. A symlink can lead elsewhere. The prefix is not a permission rule; even a successful read does not
show which object opened or whether the response included its contents.

Coverage is intentionally narrow. Only a nonempty, non-interned GET string from at most 16 top-level slots,
a path shorter than 4096 bytes and an immediate assignment or argument send after concatenation are tracked.
Only the latest matching composition and one in-flight read are held per request, with at most 64 observations.
Nested inputs, transformations, optimized-away operations and other opcode shapes can lose attribution. Equal
bytes alone never establish origin. With the setting on, `ember_stats()['read_untracked']` counts observed
non-URL `file_get_contents` calls without supported evidence or capacity in HTTP requests, per process. Such
calls do not produce local read events; absence of an event does not imply absence of a read.

## SDK

The [SDK](README.md) is a Composer package (`cloudproud/ember.php`, PHP 7.4+, no required packages). Like the extension,
it submits the `http` event, database connections you tell it about, and spans as OTLP. With the native
sender or agent it also sends `SIGNAL_REQUEST_START` and `SIGNAL_REQUEST_END`; the pure PHP worker
gets the request key in each queue item instead. An unavailable or full transport drops the submission, counted in
`Ember\Client::stats()` (`sent`, `dropped`, and `spans_dropped` for a span too large to send).

Drop-in, without changing the service's code: `auto_prepend_file=/opt/ember/sdk/bootstrap.php` in `php.ini`
(["Install"](#install)). It starts a client for each HTTP request with the `ember.*` settings above.

In the service's Composer project, register the [public SDK repository](https://github.com/cloudproud/ember.php)
and install the package:

```sh
composer config repositories.ember git https://github.com/cloudproud/ember.php.git
composer require cloudproud/ember.php
```

For standalone delivery without FFI, [prepare a private encrypted queue and schedule a PHP worker](README.md#pure-php-delivery).
Preparation installs the public key automatically; set only `phpQueue` in the web client. This needs 64-bit
PHP 8.2+ and sodium. Alternatively [download the matching native library](README.md#native-standalone-delivery).
To use the agent, load Composer's autoloader at the top of the front controller:

```php
$ember = new Ember\Client(new Ember\Config(
    '/run/ember/ember.sock',  // the service's agent socket (the default)
    65536,                    // body bytes captured per request
    ['10.0.0.0/8'],           // trusted proxies
    true,                     // enabled
    'unknown_service:php',    // the spans' service.name
    'cookie:session_id'       // the actor key, as ember.actor writes it
));
$ember->start();              // private trace ID, SIGNAL_REQUEST_START, response size counting
// … the request …
$ember->finish();             // optional: otherwise when PHP ends the request, after the shutdown functions
```

`new Ember\Client()` reads the `ember.*` settings with `Ember\Config::fromIni()`, including standalone delivery.
To specify standalone in code (PHP 8 named arguments):

```php
$ember = new Ember\Client(new Ember\Config(keyFile: '/run/secrets/ember.key', node: 'blog'));
$ember->start();
```

Use `nativeLibrary:` to override the library path. `service:` only sets the OTLP resource name; `node:` names
the enrolled service. Do not start a second client when the bootstrap is prepended:
`Ember\Client::current()` is the request's client.

Spans:

```php
$tracer = Ember\Client::current()->tracer('shop');
$span = $tracer->startSpan('GET /cart', Ember\Span::KIND_SERVER, ['http.route' => '/cart']);
$child = $tracer->startSpan('load cart', Ember\Span::KIND_INTERNAL, [], $span);
$child->setStatus(Ember\Span::STATUS_ERROR, 'timeout');
$child->end();
$span->end();
```

A root span's trace ID is the request's private Ember trace ID, so Ember joins the spans to the
request. Ended spans are sent when the request finishes (`flush()` sends them earlier); spans still open then are not
sent. A span that alone exceeds a submission (196608 bytes) is dropped and counted.

With `open-telemetry/sdk` installed, `Ember\OpenTelemetry\SpanExporter` exports OpenTelemetry's spans the same way
(the class exists only when the OpenTelemetry SDK is installed):

```php
$provider = new OpenTelemetry\SDK\Trace\TracerProvider(new OpenTelemetry\SDK\Trace\SpanProcessor\SimpleSpanProcessor(
    new Ember\OpenTelemetry\SpanExporter(Ember\Client::current())));
```

Flush a batching processor before the request ends: the producer stamps spans with the request their process serves
when they arrive.

Database connections: `new Ember\Mysqli(…)` in place of `new mysqli(…)` signals each connection it opens, or call
`$ember->databaseConnection($id, $server)` after connecting, with the server's id of the connection
(`mysqli_thread_id($link)`, `pg_get_pid($pg)`) and the server it reached: `HOST:PORT` (an IPv6 address in brackets)
or `unix:PATH` (for PostgreSQL the socket file, `unix:/run/postgresql/.s.PGSQL.5432`); anything else is not sent.
With the extension loaded both do nothing: it signals mysqli and pgsql connections itself.

### PHP and WASM benchmarks

`make bench-php BENCH_MODES=php` runs the PHP producer with a 128 MiB PHP
memory limit. It needs 64-bit PHP 8.5+, OpenSSL, sodium, mbstring, ctype, Composer and protoc. No FFI, WASM or Rust
is needed for that mode. Omit `BENCH_MODES=php` to compare against native Rust via FFI and verify HTTP, trace
and server vectors and decrypted evidence. Benchmark dependencies stay in `data/php-pure/`.

`make bench-wasm` runs an isolated Linux CLI comparison of native Rust via FFI, the same
Rust core compiled to WebAssembly and transpiled to PHP, and the WebAssembly interpreter. It needs 64-bit
PHP 8.5+ with OpenSSL (for independent evidence verification), FFI for the native baseline, Composer and protoc.
The pinned runtime supplies both engines. Use `BENCH_MODES=compiled` to run only the transpiled version.
Benchmark dependencies and generated PHP stay in `data/php-wasm/`, outside the SDK.

`make bench-direct` measures response completion and worker occupancy with four local FPM workers,
APCu, TLS and the signed receiver. Run as a non-root user with Python 3.11+, OpenSSL and matching
`BENCH_PHP` and `BENCH_FPM` executables. Set `BENCH_APCU=apcu.so` if not already loaded and
`PURE_AUTOLOAD` for phpseclib before PHP 8.5.

Each `bench-php` and `bench-wasm` mode runs in a fresh process. Times cover local extraction and sealing of synthetic HTTP events,
not request capture, the production sender's enqueue or network delivery. The harness decrypts and
checks the evidence outside the timer. WASM is not a production PHP transport.

## Use from your code (optional)

Tell the sensor who the request belongs to; reports then carry the user's keyed hash. `ember_set_actor()` sets the
request's actor over what `ember.actor` read, such as a claim of the token the service verified:

```php
if (function_exists('ember_set_principal')) {
    ember_set_principal((string) $user->id);
    ember_set_actor($claims['sub']);
}
```

`Ember\Client::setPrincipal()` and `setActor()` do the same on an SDK client.

`ember_trace_id(): ?string` returns the private Ember trace ID for this monitored request or, with the extension,
a monitored CLI run (the SDK defines these functions when the extension is absent). It is 32 lowercase hex digits,
or `null` when inactive. The getter never generates an ID or reads a header. Use it only for trusted local
instrumentation; never return it to a client, put it in baggage or log it.

## Check that it works

- `php -m | grep ember` lists the extension.
- `ember_stats()` (extension) returns `['sent' => …, 'dropped' => …]` for the current PHP process;
  `Ember\Client::stats()` the SDK's counts. With the extension, the SDK's span submissions go through the
  extension's `ember_export_traces(string $otlp): bool` and count in both. `sent` means accepted by the local
  queue, not delivered to the platform. For standalone delivery check the service node's instance and activity.
- In agent mode, the agent's `/metrics` counts the service's submissions:
  `ember_agent_submissions_total{socket="service:blog",result="accepted"}` and
  `ember_agent_capture_shipped_total{node="blog"}`.
- To inspect agent mode with synthetic inputs only, stop the agent and run `ember listen /srv/ember/blog/ember.sock`.
- The extension logs drops to the server's error log at most once a minute: `ember: dropped N submissions …`. A missing
  socket means the agent is not running or the directory is not mounted.

For an isolated **test** platform, exercise both standalone paths with a service-scoped connection key:

```shell
make smoke EMBER_KEY_FILE=/absolute/path/to/test.key EMBER_NODE=shop
```

This runs the packaged integrations against loopback with Docker host networking, using the caller's user ID.
It reports local enqueue success. Verify the requests and spans on the test service node.

## Notes

- After a restart or deploy, the first requests compile every PHP file once and each is reported as `include`; on
  a host with many sites the agent's queue must absorb such bursts (systemd hosts allow 512 queued datagrams).
- If OPcache is disabled, `include` events are not reported at all; if it is enabled but cannot cache (shared
  memory full), every request recompiles and reports again.
- The SDK adds one output buffer for HTTP requests (`ob_get_level()` is one higher) and starts later than the
  extension: started by the bootstrap, it misses nothing the script does; started by the service's code, its database
  signals before `start()` are not sent.
- The extension signals database connections for mysqli and pgsql, when the script connects:
  `mysqli_connect`, `mysqli_real_connect`, `new mysqli(…)`, `mysqli::connect` and `mysqli::real_connect`,
  persistent `p:` hosts included, and `pg_connect` and `pg_pconnect`, a reused link again each time. The server is
  the one mysqlnd or libpq reached: for mysqli `localhost` is the unix socket (`unix:/tmp/mysql.sock` unless a socket
  or `mysqli.default_socket` names another), any other host TCP (port 3306 when none); for pgsql `pg_host` and
  `pg_port`, a socket directory naming its socket file. Connections opened through PDO are not signaled. Behind a
  database proxy (ProxySQL, MaxScale, PgBouncer) the id and server the client sees are the proxy's.
- The SDK signals only the connections it is told about (`Ember\Mysqli`, `databaseConnection()`). It has no `php`
  events: commands, writes and connections the script makes go unseen without the extension.
