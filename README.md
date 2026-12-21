# Ember for PHP

Capture HTTP requests and export spans in PHP 7.4 or newer. Use the Ember host agent, the standalone native
library or the Ember extension. If `ember.so` is loaded, it handles request capture and delivery; the SDK adds spans.

## Install

From your service's Composer project, register the public Git repository and install the SDK.
The package is not on Packagist. You need Git and Composer, but no GitHub account or SSH key.

```sh
composer config repositories.ember git https://github.com/cloudproud/ember.php.git
composer require cloudproud/ember.php:0.1.0
```

## Capture requests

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

## Standalone delivery

Without an agent or extension, use `ext-ffi` only with trusted PHP code. On Linux x86-64 with glibc, use the
native library from the same GitHub release as the Composer package:

```sh
curl -fsSLO https://github.com/cloudproud/ember.php/releases/download/v0.1.0/libember_native-linux-amd64.so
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
