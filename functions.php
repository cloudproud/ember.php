<?php
/*
 * The global functions the extension defines, for requests without it: ember_trace_id(), ember_set_principal() and
 * ember_set_actor() act on the client of the request in progress (Ember\Client::current()).
 */

if (!\function_exists('ember_trace_id')) {
    /** The current private Ember trace ID for trusted local instrumentation, or null. */
    function ember_trace_id(): ?string
    {
        $client = \Ember\Client::current();
        return $client !== null ? $client->requestId() : null;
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
