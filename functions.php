<?php
/*
 * Without the extension these functions act on the current SDK client.
 */

if (!\function_exists('ember_trace_id')) {
    /** The current private Ember trace ID for trusted local instrumentation, or null. */
    function ember_trace_id(): ?string
    {
        $client = \Ember\Client::current();
        return $client !== null ? $client->requestId() : null;
    }
}

if (!\extension_loaded('ember') && !\function_exists('ember_set_route')) {
    /** A trusted router's template, never the incoming path. Empty means no route matched. */
    function ember_set_route(string $route): void
    {
        $client = \Ember\Client::current();
        if ($client !== null) {
            $client->setRoute($route);
        }
    }
}

if (!\function_exists('ember_set_principal')) {
    /** Records the principal the script authenticated for this request; the last call wins. */
    function ember_set_principal(string $principal): void
    {
        $client = \Ember\Client::current();
        if ($client !== null) {
            $client->setPrincipal($principal);
        }
    }
}

if (!\function_exists('ember_set_actor')) {
    /** Records the actor of this request over the configured actor key; the last call wins. */
    function ember_set_actor(string $actor): void
    {
        $client = \Ember\Client::current();
        if ($client !== null) {
            $client->setActor($actor);
        }
    }
}

if (!\function_exists('ember_set_fingerprint')) {
    /** Adds a pair to what this request's client software shows of itself; the last value of a key wins. */
    function ember_set_fingerprint(string $key, string $value): void
    {
        $client = \Ember\Client::current();
        if ($client !== null) {
            $client->setFingerprint($key, $value);
        }
    }
}
