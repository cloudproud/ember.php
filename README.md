# Ember for PHP

Capture HTTP requests and export spans. Choose a scheduled pure PHP worker (64-bit PHP 8.2+), the host agent
or the standalone native library (PHP 7.4+). If `ember.so` is loaded, it handles request capture and delivery;
the SDK adds spans.

## Install

From your service's Composer project, register the public Git repository and install the SDK.
The package is not on Packagist. You need Git and Composer, but no GitHub account or SSH key.

```sh
composer config repositories.ember git https://github.com/cloudproud/ember.php.git
composer require cloudproud/ember.php:0.14.1
```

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
   one batch (default 4,000 ms budget, 64 queued submissions, 1 MiB or about 3,000 spans); overlapping
   drains skip. `accepted` counts submissions acknowledged by Ember, `dropped` counts consumed losses,
   `reason` describes the run and `lastSuccess` is the last acknowledgement in Unix seconds or `null`. A new
   worker registers a new instance when it has work. Reuse a worker for frequent drains; respect enrollment limits.
   For a local health check, `Ember\Pure\Worker::lastSuccess($dir)` reads the last acknowledgement
   without credentials or network access. It returns `null` if unknown, busy or unavailable.

   To reach Ember at a different edge API URL than the connection key's, append it to both commands
   (`... shop https://edge.example.com`) or pass `apiUrl:` to `Ember\Pure\Worker`. It must be an absolute
   `https` URL (plain `http` only on loopback unless `EMBER_ALLOW_INSECURE_HTTP=1`); an invalid one stops
   the worker. Empty uses the key's URL.

   When updating from a version before 0.10.0, update the web process and the worker together, or the worker first. The
   new worker delivers the requests an older SDK queued; an older worker drops those a newer SDK queued and counts
   them in `dropped`.

   The worker, not the web process, removes values before it seals them: see [Redact values](#redact-values).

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
native library from the same GitHub release as the Composer package:

```sh
curl -fsSLO https://github.com/cloudproud/ember.php/releases/download/v0.14.1/libember_native-linux-amd64.so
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

Optionally set `ember.api_url=https://edge.example.com` (or `new Ember\Config(apiUrl: ...)`) to replace the
connection key's edge API URL; empty uses the key's. An invalid URL disables standalone delivery.
The SDK and the library must come from the same release: older libraries ignore this setting.

The library seals and sends records in the background. Failed standalone delivery never falls back to the agent.

## Redact values

Values you name are replaced by `[redacted]` before the SDK hashes, seals or sends anything. Names, counts and
sizes stay.

| | `php.ini` | `Ember\Config`, `Ember\Pure\Worker` |
|---|---|---|
| rules | `ember.redact` | `redact:` |
| identity key | `ember.identity_key_file` | `identityKeyFile:` |

```ini
ember.redact="query.*, !query.limit, header.referer, body.**.email"
ember.identity_key_file=/etc/ember/identity.key
```

- **Rules** are separated by commas or spaces: `path.uri`, `query.NAME`, `header.NAME`, `body.FIELD` and
  `fingerprint.KEY` for requests, and
  `span.KEY`, `event.KEY`, `link.KEY`, `resource.KEY`, `scope.KEY` and `span.status.message` for spans. `*` matches
  any characters, `**.` any number of levels, and `items[]` the elements of a list. A rule for an object covers
  everything in it. `!` keeps what a rule matches. The last matching rule wins.
- **Secret fields** need no rule. A name is secret, in any case, when it contains `pass`, `pwd`, `secret`, `token`,
  `api_key`, `authorization`, `cookie`, `session`, `credential`, `signature`, `jwt`, `csrf`, `cvv`, `x-auth`, or
  `private`, `access`, `signing` or `encryption` before `key`; or when one of its words is `otp`, `totp`, `cvc` or `sig`.
  This covers headers, query parameters, JSON and form fields with everything below them, and span attributes. Their
  values are left out of the sealed evidence, unless a rule keeps them. Ember still sees their type and length.
  `Authorization` and `Cookie` headers only ever leave as a length.
- **Secrets inside other values** go the same way: the password in `https://user:password@host`, `token=...` in a URL, a
  query or a connection string, secret fields of JSON in a string, and SQL literals in `db.query.text`
  that belong to a column with a secret name.
- **Everything else** needs your rule. A field called `value` stays, because most hold no secret. Name yours by path:

  ```ini
  ember.redact="body.login.value, body.**.entries[].value, span.app.config.value, span.app.items[].email"
  ```

  A secret without its name before it, as in a log message, in the URL's path or in a text or XML body, is not found
  either: use `span.KEY`, `path.uri` or `body`, and `span.db.query.text.$*` for SQL literals without
  a column. Ember then no longer compares those values.
- **Map attributes** (`['password' => ..., 'id' => 7]`), also in lists, lose the values under secret names before
  they reach any transport. No rule keeps those.
- **Never redacted**: route templates, the path of a request no route matched, field names and span names. Keep secrets
  out of them. An `ember.actor` read from
  a credential, such as `cookie:NAME`, is sealed as it is without an identity key: set one or choose another actor.
- **Identity key**: a file with 32 to 1,024 bytes of secret text, such as the output of `openssl rand -hex 32`.
  Principals, client addresses and actors then become `HMAC-SHA256(key, "user:" + value)` (`address:`, `actor:`),
  and headers with a client address are redacted. Ember never receives the key: only you can tell which user a value
  stands for, with `printf %s user:42 | openssl dgst -sha256 -hmac "$KEY"`. The hashes of [who may do what](#who-may-do-what)
  are then made with this key too. A new key makes every identity new.
- **Invalid settings** or an unreadable key file stop delivery, never your service. The reason is in PHP's error log.

With the native library, set them in `php.ini` or `Ember\Config`, and update the library with the SDK: one older
than 0.9.0 drops HTTP events, and one older than 0.10.0 leaves out the
[client fingerprint](#client-fingerprint) and the duration. With the
pure PHP queue, the **worker** applies them; the queue holds the original values, encrypted. `ember-php` reads them
from the `php.ini` of the command line, which is often another file than the web server's, or takes them after the API
URL (empty for the key's own). Quote the rules:

```sh
vendor/bin/ember-php drain /var/lib/ember/shop /etc/ember/shop.key shop '' 'query.*, !query.limit' /etc/ember/identity.key
```

The worker then reports the `reason` `redaction` for invalid settings and leaves the queue as it is.

These settings do nothing with the host agent or `ember.so`. The agent holds the rules for the services it reports;
set them there. Both need a build with Ember runtime 0.7.0 or later; an older agent drops this SDK's HTTP events.
With a runtime before 0.8.0 they leave out the client fingerprint and the duration.

## Client fingerprint

Each HTTP event also says what the client's software shows of itself, so Ember finds a scanner that changes its address. It
names software, never a person, and Ember stores only keyed hashes of the values outside the sealed evidence.

| pair | what | when |
|---|---|---|
| `http.headers` | the names of the request's headers in the order received, without those that vary or that proxies add | Apache's PHP module, PHP-FPM behind Apache or nginx, and PHP's own web server |
| `tls.ja4` | the JA4 digest of the client's TLS handshake | a trusted proxy passes it in the header you name |
| `http.user_agent` | the `User-Agent` header, which Ember reads from the event's headers | always |
| your own | what `ember_set_fingerprint()` adds | you call it |

Other servers may mix the header names for each request, as Caddy does, so the SDK leaves them out there and in sequential
workers. nginx 1.31 always passes `Host` first.

PHP never sees the TLS handshake. If your proxy can compute its JA4 digest, name its header and trust the proxy, in
`php.ini` or as `ja4Header:` and `trustedProxies:` of `Ember\Config`. The proxy must overwrite that header, or a client could
claim any digest:

```ini
ember.trusted_proxies=10.0.0.0/8
ember.ja4_header=Client-JA4
```

Add what only your service knows about the software, such as the version of your app. The last value of a key wins:

```php
ember_set_fingerprint('app.version', $_SERVER['HTTP_X_APP_VERSION'] ?? ''); // or $client->setFingerprint()
```

A key is 1 to 64 of `a-z0-9._-`, a value 1 to 1,024 bytes, and a request holds at most 32 pairs. Anything else is ignored.

To send none of it, [redact](#redact-values) `fingerprint` and `header.user-agent`. The event also holds how long the request
took and, with a valid `traceparent` header, the caller's span ID.

**When you update from a version before 0.10.0**, requests that `ember_set_route('')` reports appear under their path instead
of the script, and with `ember.so` nothing here changes until you use an extension build that sends it.

## Framework routes and sequential workers

A router can call `ember_set_route('/orders/{order}')` with a declared template, never a request path or
bound value. Use `ember_set_route('')` only when routing failed. Ember keeps the requested path as a field
and marks explicit routing misses with response 404 or 405 as unmatched. Their operation is the requested path, so a scan
shows as the paths it tries; Ember never learns them. A 405 on a declared route is unmatched
too and keeps the route; a 404 there is ordinary use. Without router context the operation still names the PHP script. With `ember.so`, use an extension build that also exposes `ember_set_route`.

Requests follow Ember's operation standard 1.0 with full capture: an operation is the method and the declared route,
or the script without one, or the path when routing failed.

In a sequential worker without the extension, use a fresh client per unit. Call `startScope()` instead of
`start()`, then `finish()` for a job or `finishHttp($server, $body, $status, $responseBytes)` for an HTTP
request. The latter takes request-local CGI variables, raw request body and response measurements. Always
finish, including on failure. Scopes cannot overlap. The [Laravel integration](https://github.com/cloudproud/ember.laravel#install)
manages these boundaries for Laravel.

## Database connections

Ember's database sensor reports every statement with the number of its connection. The SDK tells Ember which connections a
request or job uses, so that its statements join it. This works with the host agent and native delivery, not with the pure
PHP queue.

- **mysqli**: use `new Ember\Mysqli(...)` in place of `new mysqli(...)`. Each request or job that uses it is signaled.
- **PDO** with PostgreSQL, MySQL or MariaDB: call `pdoConnection()` once in every request or job that uses the connection,
  the first time right after connecting:

  ```php
  $pdo = new PDO('pgsql:host=db.internal;port=5432;dbname=shop', $user, $password);
  Ember\Client::current()?->pdoConnection($pdo, 'db.internal:5432');
  ```

  Name the server as the PDO reached it: `HOST:PORT`, or `unix:PATH` with the socket file, which is
  `DIR/.s.PGSQL.5432` for PostgreSQL. Leave out the call when you don't know which server it was, as with a list of hosts.
- **Anything else**: pass the number and the server to `databaseConnection()`.

PostgreSQL's driver knows the number. PHP does not expose MariaDB's or MySQL's, so the first call for a `PDO` object runs
`SELECT CONNECTION_ID()` on it: one round trip per connection, and per request for a persistent one. You will see this
statement in Ember and in your database's log. It never fails your request, but like any statement it changes what
`lastInsertId()`, `FOUND_ROWS()` and `ROW_COUNT()` answer. That is why you call it right after connecting. The number is
kept for later calls with the same object.

Ember gives a statement to the last request or job that signaled its connection before the statement ran. A long-lived
worker therefore signals its connection again for each job. When a job ends, the SDK signals that its connections belong
to no job, and does the same for persistent connections at the end of a request. A connection that a worker opens before
its first job is signaled with a client you did not start: `(new Ember\Client())->pdoConnection($pdo, 'db.internal:5432')`.

Keep the clocks of the service and the database in sync. When they differ, statements of jobs that follow each other
directly can appear with the wrong one. A statement more than 15 minutes after the call may not join. This needs an Ember
runtime later than v0.8.0 in the native library or host agent. With an older one, the statements of quick successive jobs
appear with a later job.

Behind a connection pooler such as PgBouncer, the number is the pooler's and statements do not join.

With `ember.so` the extension signals mysqli and pgsql connections itself. It does not signal PDO, and the SDK then sends no
signals either.

The [Laravel integration](https://github.com/cloudproud/ember.laravel#database-connections) does all of this for you.

## Who may do what

Ember finds requests in which somebody reads or changes a record that is not theirs to touch. For that the SDK compares two
things below your own checks: which records your code looked for, got or changed in a request, and who asked.

```php
$pdo = new PDO('pgsql:host=db.internal;dbname=shop', $user, $password);
Ember\Client::current()?->watch($pdo);             // once, right after connecting

ember_set_principal((string) $row['id']);          // the authenticated user of the request
ember_set_person($row);                            // the signed-in user's row, as your database returned it
ember_claim('update-order', $allowed, 'orders');   // optional: what your own check said, about which table
```

With `new Ember\Mysqli(...)` you need no `watch()`. For another database layer, call `$client->statement()` with each
statement and its rows, also when it found nothing. Call both identity functions after authentication. Without
`ember_set_person()` the SDK sends no access. Without `ember_set_principal()` Ember can't learn or compare it.
The principal goes into the encrypted evidence unless you set an [identity key](#redact-values), which replaces it
with a keyed hash. `ember_set_person()` doesn't set or replace the principal.

A role, a company or a relative that is in a table of its own needs no setup. What your code looks up there by the person's `id`,
Ember learns as something of that person, and it counts in their later requests too.

**What the SDK reads**: the SQL text, the values you bind, how many rows a statement gave or changed, and the first 12 rows as
your code fetches them. It never fetches a row, reads a stream or runs a query of its own. At most 64 statements and
64 KiB count per request; of the statements at most 48 are reads, so that later changes still fit.

**What stays on the host**: every value. The SDK passes them to the local agent, native library or, encrypted, PHP queue. There
they are read and thrown away; the sealed event does not have them either. Values of columns with a
[secret name](#redact-values), long texts and amounts never leave your PHP process. A secret that you bind as a parameter has
no column name there, and does go to the agent on this host. So does a short text or amount that you write in the SQL itself.

**What leaves the host**: names of tables and columns, how many records, what a lookup by the person's `id` asked for that found
nothing, the form of a value (such as a number, a word or a UUID), which columns match which columns of the person, and keyed hashes:

- the same for everybody: of record IDs, of single words such as `draft` or a class name, of the numbers -9 to 9 and of the person's
  own words, numbers and keys;
- of every number above 0 and every key together with the person's `id`. By it Ember sees that this person meets the same thing again,
  such as the company they work for. For another person that thing has another hash. Without the person's `id` there is none.

You decide what is left out:

- **Leave out a column** where you set your [redaction rules](#redact-values): `access.patients.diagnosis`, or
  `access.who.email` for a column of the person. Of a record Ember then only sees whether there is a value, of the person
  nothing, and of a lookup only that it asked for one. This also holds for a column that comes back under another name, such as
  `diagnosis AS d`. A column of the person with such a name is left out too, unless it is the `id`.
- **Leave out tables** your framework keeps for itself, such as sessions, with `ember.framework_tables=sessions,cache` or
  `frameworkTables:`. Names must match exactly.
- **Switch it off** with `ember.access=0` in `php.ini` or `access: false` in `Ember\Config`.

`watch()` sets `PDO::ATTR_STATEMENT_CLASS`, and answers `false` when it can't. Not observed are:

- persistent PDO connections, for which PHP allows no statement class, and connections with a statement class of your own;
- `PDO::exec()`, and with mysqli `multi_query()`, `execute_query()`, `stmt_init()` and the procedural functions;
- rows without column names, such as `PDO::FETCH_COLUMN`, `FETCH_KEY_PAIR` and `bind_result()`, and `FETCH_NUM` with PostgreSQL, whose
  driver would ask the server for the names;
- rows of PDO by name in which two columns have the same name, as `FETCH_ASSOC` and `FETCH_OBJ` give them, also where `FETCH_GROUP` or a
  property of your class can hide that. With `FETCH_NUM` and `FETCH_BOTH` they count, but not with PostgreSQL;
- unbuffered mysqli results, and `foreach` over a statement before PHP 8. The statement itself counts;
- jobs and the command line, and any service with `ember.so`.

Of a statement that joins tables, only the records of the first count, or in `DELETE b FROM a JOIN b` those it deletes. What came back of
another table, or what a join or a query within the condition asked of it, stands beside them as `TABLE_COLUMN`, such as
`customers_role`. Of queries brought together with `UNION`, `EXCEPT` or `INTERSECT`, Ember only sees that they read, and how many rows
came back. Of a statement that begins with `WITH`, or that reads from a query, a function or `patients AS p (a, b)` in place of a
table, it learns nothing about records.

This needs an Ember runtime with access support in the agent, library or worker; an older one ignores it. Roles, companies and
relatives in tables of their own need v0.11.0. Update the worker of `Ember\Pure` after the platform: one with a runtime before v0.11.0
refuses what this version sends.

## Spans

```php
$span = Ember\Client::current()->tracer('shop')->startSpan('cart.load');
try {
    loadCart();
} finally {
    $span->end();
}
```

In an HTTP request these spans become children of one server span with the request's method, route and outcome.
The SDK opens it with the first span unless your code starts its own `Span::KIND_SERVER` span. A route
from `ember_set_route()` also names that span. Without one, the span names the PHP script. A request without
other spans has no trace. `Ember\Mysqli` stops adding spans at 512 per request or job. Ember keeps the shape of
the first 128 of a larger trace and compares the kinds of all of them.

`new Ember\Mysqli(...)` in place of `new mysqli(...)` adds a span per query and prepared execution, with the
verb, server, database and connection ID. Buffered SELECTs report rows returned and writes report rows affected
when mysqli supplies a count. No rows or bindings enter the span. For PDO and outgoing HTTP, pass the attributes yourself:

```php
use Ember\Span;

$sql = 'SELECT status FROM orders WHERE id = $1';
$query = $tracer->startSpan('db.query', Span::KIND_CLIENT, Ember\Sql::attributes($sql, 'postgresql') + [
    'db.system.name' => 'postgresql', 'db.namespace' => 'shop',
    'server.address' => 'db.internal', 'server.port' => 5432,
]);
$call = $tracer->startSpan('payment.charge', Span::KIND_CLIENT, [
    'http.request.method' => 'POST', 'url.scheme' => 'https', 'server.address' => 'pay.example.com',
]);
```

`Ember\Sql::attributes` accepts `postgresql`, `mysql` and `mariadb`. Like `Ember\Mysqli`, it adds
`db.query.template` for recognized, complete statements up to 8 KiB. An investigator can see table and column
names, not literal values. Use `span.db.query.template` to remove the template before sealing.

For existing OpenTelemetry client spans with one of those systems, the SDK replaces `db.query.text` and
`db.statement` with templates under their original names so your agent or worker's existing rules still apply.
It drops `db.query.parameter.*` and omits SQL it can't normalize. Don't put a query in the span name.

Call `setStatus(Span::STATUS_ERROR)` on failures. Use fixed span names, never identifiers, user input or URLs: Ember shows
the name of an internal span as readable text.

### Background jobs

A command-line worker names each job with the attribute `ember.job` when it starts the job's span. Ember then
learns the job as an activity of its own, like a route:

```php
use Ember\Span;

while ($message = $queue->receive()) {
    $client = new Ember\Client();
    $client->startScope();
    $job = $client->tracer('worker')->startSpan('invoice.send', Span::KIND_CONSUMER, ['ember.job' => 'invoice.send']);
    try {
        sendInvoice($message);
    } catch (Throwable $e) {
        $job->setStatus(Span::STATUS_ERROR);
        throw $e;
    } finally {
        $job->end();
        $client->finish();
    }
}
```

Use `KIND_CONSUMER` for queued work and `KIND_INTERNAL` for commands and scheduled tasks. The name is fixed text of
1 to 128 characters from `A-Za-z0-9_./{}:*$[]-`, never an identifier or argument. Spans started before the job's span
ends become its children, `Ember\Mysqli` statements included. In an HTTP request the span stays a child of the request.

End spans before request shutdown. With `open-telemetry/sdk` installed, use
`new Ember\OpenTelemetry\SpanExporter(Ember\Client::current())` in a span processor and flush before shutdown.
The SDK then opens no server span of its own. A valid `http.route` on the OpenTelemetry server span also names
the HTTP event, unless `ember_set_route()` named one.

## Test

With PHP 7.4 or later, Composer, Make and curl on Linux:

```sh
make lint test
```

PHP 8.2 and later also tests the pure PHP worker. The mysqli spans need `ext-mysqli`, the native library `ext-ffi`,
`ext-sodium` and glibc 2.34. PDO connections and access need `pdo_pgsql`, `pdo_mysql` and an empty server of each, or are skipped:

```sh
export EMBER_TEST_PGSQL=pgsql://postgres:secret@localhost:5432/postgres
export EMBER_TEST_MYSQL=mysql://root:secret@127.0.0.1:3306/test
```

`make runtime` runs automatically. It verifies the [Ember runtime](https://github.com/cloudproud/ember.runtime/releases)
assets pinned by `runtime.version` and `runtime.sha256`. Update them with `make runtime-update VERSION=vX.Y.Z`, which
needs Cosign, and commit both files.

Pushing a `vX.Y.Z` tag creates the GitHub release once the tests pass. It attaches the pinned runtime's
`libember_native-linux-amd64.so` and `SHA256SUMS`.
