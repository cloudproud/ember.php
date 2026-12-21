<?php
/*
 * The SDK as a drop-in, loaded with `auto_prepend_file=/path/to/sdk/bootstrap.php`: starts an Ember\Client for each
 * HTTP request, configured by php.ini's `ember.*` settings (docs/contract.md, "Sensors"). Defines no variables in
 * the script's scope and swallows every failure of its own.
 */

require_once __DIR__ . '/autoload.php';

if (\PHP_SAPI !== 'cli' && \PHP_SAPI !== 'phpdbg' && isset($_SERVER['REQUEST_METHOD'])
    && \Ember\Client::current() === null) {
    (new \Ember\Client())->start();
}
