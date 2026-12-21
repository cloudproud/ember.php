<?php
/*
 * Loads the SDK without Composer: the Ember\ classes from src/ and the global functions. Composer users load the
 * package's own autoloader instead.
 */

if (!\class_exists(\Ember\Client::class)) {
    \spl_autoload_register(static function (string $class): void {
        if (\strncmp($class, 'Ember\\', 6) === 0) {
            $file = __DIR__ . '/src/' . \strtr(\substr($class, 6), '\\', '/') . '.php';
            if (\is_file($file)) {
                require $file;
            }
        }
    });
}
require_once __DIR__ . '/functions.php';
