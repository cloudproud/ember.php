# Ember for PHP

Capture HTTP requests and export spans. Choose a scheduled pure PHP worker (64-bit PHP 8.2+), the host agent
or the standalone native library (PHP 7.4+). If `ember.so` is loaded, it handles request capture and delivery;
the SDK adds spans.

## Install

From your service's Composer project, register the public Git repository and install the SDK.
The package is not on Packagist. You need Git and Composer, but no GitHub account or SSH key.

```sh
composer config repositories.ember git https://github.com/cloudproud/ember.php.git
composer require cloudproud/ember.php
```

For direct delivery, PHP uses the edge API in the connection key. New keys default to
`https://edge.lab.ember.cloudproud.io`. For another deployment, create the key with `ember key new --platform URL`.

## Pure PHP delivery

No FFI, Ember extension, native library, WASM runtime or resident daemon. The request needs `ext-sodium`
and a private **local** directory. A separate scheduled worker needs sodium, curl, OpenSSL, mbstring and
ctype. On PHP 8.2–8.4 also install `composer require 'phpseclib/phpseclib:^3.0.49'` for RSA-OAEP with
SHA-256. PHP 8.5+ uses OpenSSL directly. `Ember\Pure\Worker::missing()` lists missing worker requirements.

1. Store a service-scoped enrollment connection key outside the web root, readable only by the worker.
   Use HTTPS. Create an empty directory outside the web root and backups, mode 0700, one per deployment.
   Run preparation as the dedicated account that owns the queue and runs PHP, replacing `shop`
   with your service node. Only the worker needs the connection key.

   ```sh
   mkdir -m 700 /var/lib/ember/shop
   vendor/bin/ember-php prepare /var/lib/ember/shop /etc/ember/shop.key shop
   ```

   `prepare` installs the public encryption key automatically and prints `Queue ready.` No secret is
   written to the queue. For an existing 0.2.0 queue, rerun `prepare` with the original key and node
   before switching the web code. Pending captures are preserved. Remove `phpQueueKey` from your
   constructor or `ember.php_queue_key` from `php.ini`.

2. Start once in the front controller. The web process needs only the queue path:

   ```php
   require __DIR__ . '/vendor/autoload.php';

   $client = new Ember\Client(new Ember\Config(phpQueue: '/var/lib/ember/shop'));
   $client->start();
   ```

   With `auto_prepend_file`, set `ember.php_queue=/var/lib/ember/shop` in `php.ini` instead.
   Leave `ember.key_file` and `ember.node` unset in the web process: those select the native library.
   Missing or inconsistent queue metadata drops captures; it never falls back to another transport.

3. Schedule the following from the project directory, for example every five minutes via hosting-panel
   cron. Run it outside captured requests. No connection to Ember is made on an empty queue.

   ```sh
   vendor/bin/ember-php drain /var/lib/ember/shop /etc/ember/shop.key shop
   ```

   A scheduler can instead call `(new Ember\Pure\Worker($dir, $keyFile, 'shop'))->runOnce()`. It attempts
   one batch (default 4,000 ms budget, 64 queued submissions, 1 MiB); overlapping drains skip. `accepted`
   counts submissions acknowledged by Ember, `dropped` counts consumed losses, `reason` describes the run
   and `lastSuccess` is the last acknowledgement in Unix seconds or `null`. A new worker registers a new
   instance when it has work. Reuse a worker for frequent drains; respect enrollment limits.
   For a local health check, `Ember\Pure\Worker::lastSuccess($dir)` reads the last acknowledgement
   without credentials or network access. It returns `null` if unknown, busy or unavailable.

`$client->backend()` reports the selected transport. `Client::stats()['sent']` counts local acceptance,
not delivery. Each HTTP event or span export is encrypted locally with a sodium sealed box.
Database connection signals are not queued: a later drain could associate statements with the wrong request.
Use the native sender or host agent for those joins.
Requests never wait on enrollment, network delivery or a lock. Local filesystem operations still cost time:
do not use network mounts. There are 256 slots (up to about 49 MiB); contention, full queues or worker
failures lose captures. Each drain discards items older than 15 minutes as it encounters them. If scheduling
stops, ciphertext remains until drained or removed. Use the agent or native library for high volume.

A `busy` drain means another process holds the worker lock. Missing or unusable worker state returns
`configuration`. Rerun `prepare` with the same key and node to recreate a missing `worker` file without
discarding queued captures. The previous acknowledgement and backoff are lost with the file.

The directory, its parents and the scheduler must be trusted. A public key protects confidentiality, not
writer identity. Same-account plugins are not isolated; do not use this mode across mutually untrusted
sites or where credentials and storage cannot be protected. For rotation, drain the previous queue, prepare
a new directory with the new key and update the queue path. For federated credentials with a token
file, use the PHP API and inject a separate persistent random 32-byte `queueSeed:` secret into the worker
at preparation and every drain. Never put this seed in request configuration.

## Host agent

With the host agent listening on `/run/ember/ember.sock`, start the client at the top of the front controller:

```php
<?php
require __DIR__ . '/vendor/autoload.php';

$client = new Ember\Client();
$client->start();
```

The client finishes automatically at shutdown. To run without editing the front controller, set
`auto_prepend_file=/absolute/path/to/vendor/cloudproud/ember.php/bootstrap.php` in `php.ini` instead.
Do not start a second client. `Ember\Client::current()` returns the active client.

## Native standalone delivery

Without an agent or extension, use `ext-ffi` only with trusted PHP code. On Linux x86-64 with glibc, use the
native library pinned by the installed Composer package. For SDK 0.4.0 and earlier, use the library and checksums
on the matching [PHP release](https://github.com/cloudproud/ember.php/releases) instead.

```sh
sdk=vendor/cloudproud/ember.php
base="https://github.com/cloudproud/ember.runtime/releases/download/$(cat "$sdk/runtime.version")"
curl -fsSLO "$base/libember_native-linux-amd64.so" &&
  grep '  libember_native-linux-amd64.so$' "$sdk/runtime.sha256" | sha256sum -c - &&
  sudo install -D -m 0644 libember_native-linux-amd64.so /opt/ember/libember_native.so
```

Store the connection key outside the document root, readable only by the service account. Set these values in
`php.ini`, replacing `shop` with your service node, then restart the PHP workers:

```ini
ffi.enable=true
ember.node=shop
ember.key_file=/etc/ember/shop.key
ember.native_library=/opt/ember/libember_native.so
```

The library seals and sends records in the background. Failed standalone delivery never falls back to the agent.

## Framework routes and sequential workers

A router can call `ember_set_route('/orders/{order}')` with a declared template, never a request path or
bound value. Use `ember_set_route('')` only when routing failed. Ember keeps the requested path as a field
and marks explicit routing misses with response 404 or 405 as unmatched. Without router context the operation
still names the PHP script. With `ember.so`, use an extension build that also exposes `ember_set_route`.

In a sequential worker without the extension, use a fresh client per unit. Call `startScope()` instead of
`start()`, then `finish()` for a job or `finishHttp($server, $body, $status, $responseBytes)` for an HTTP
request. The latter takes request-local CGI variables, raw request body and response measurements. Always
finish, including on failure. Scopes cannot overlap. The [Laravel integration](https://github.com/cloudproud/ember-laravel#install)
manages these boundaries for Laravel.

## Spans

```php
$span = Ember\Client::current()->tracer('shop')->startSpan('cart.load');
try {
    loadCart();
} finally {
    $span->end();
}
```

End spans before request shutdown. With `open-telemetry/sdk` installed, use
`new Ember\OpenTelemetry\SpanExporter(Ember\Client::current())` in a span processor and flush before shutdown.

## Building and testing

The [extension](SENSOR.md) and Composer SDK share this repository. `make build PHP_IMAGE=php:8.3-apache`
produces the extension and matching native sender in `data/php/php-8.3-apache/`. Docker with BuildKit
and GNU Make are required. The build downloads and checks the public runtime pinned by `runtime.version`
and `runtime.sha256`. Only `make runtime-update VERSION=vX.Y.Z` changes the pins.

Run `make test` for one image and `make test-all` for PHP 8.1–8.4 plus the SDK and standalone worker.
Before PHP 8.5, set `PURE_AUTOLOAD` to a Composer autoloader providing phpseclib 3 for worker tests.
`make release` packages the SDK, extension bundles, runtime pins and checksums.
