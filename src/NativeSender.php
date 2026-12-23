<?php

namespace Ember;

/**
 * @internal The native library owns the bounded per-process sender cache and closes it at normal process exit.
 * PHP destroys FFI objects at the end of each request; never wait there for a flush or free a borrowed sender.
 */
final class NativeSender
{
    // const char * lets FFI borrow the binary PHP string; the native function reads exactly len bytes.
    private const API = <<<'C'
void *ember_sender_get(const char *key_file, const char *kind, const char *node, const char *addresses, const char *api_url);
int ember_sender_push(void *handle, const char *data, size_t len);
C;
    // Only declared when used: an older library lacks it, and must then send nothing.
    private const REDACTING = <<<'C'
void *ember_sender_get_redacting(const char *key_file, const char *kind, const char *node, const char *addresses, const char *api_url, const char *redact, const char *identity_key_file);
C;

    /** @var bool one log line per process, or per request where PHP resets it */
    private static $logged = false;

    /** @var Config */
    private $config;
    /** @var int|null */
    private $pid;
    /** @var \FFI|null */
    private $ffi;
    /** @var \FFI\CData|null */
    private $sender;

    public function __construct(Config $config)
    {
        $this->config = $config;
    }

    /** Called under Client's error handler. An unavailable or restricted FFI must not interrupt request setup. */
    public function push(string $submission): bool
    {
        if ($this->deliver($submission)) {
            return true;
        }
        $this->explain();
        return false;
    }

    /** Says why nothing is sent when the redaction settings are the cause; the library itself stays silent in PHP. */
    private function explain(): void
    {
        $file = \trim($this->config->identityKeyFile);
        if (self::$logged || (\trim($this->config->redact) === '' && $file === '')) {
            return;
        }
        if ($this->sender === null) {
            $reason = 'ember.redact and ember.identity_key_file need valid values and the native library of SDK 0.7.0 or later';
        } elseif ($file !== '' && (!\is_readable($file) || \filesize($file) < 32)) {
            $reason = 'ember.identity_key_file does not name a readable key of at least 32 bytes';
        } else {
            return;
        }
        self::$logged = true;
        \error_log('Ember sends nothing: ' . $reason);
    }

    private function deliver(string $submission): bool
    {
        try {
            $pid = \getmypid();
            if ($pid !== $this->pid) {
                // Also after pcntl_fork: never submit to a worker thread belonging to the parent.
                $this->pid = $pid;
                $this->sender = null;
                $config = $this->config;
                if (!$pid || !\extension_loaded('ffi') || ($config->keyFile[0] ?? '') !== '/'
                    || ($config->nativeLibrary[0] ?? '') !== '/' || $config->node === ''
                    || \strpos($config->keyFile, "\0") !== false || \strpos($config->node, "\0") !== false
                    || \strpos($config->nativeLibrary, "\0") !== false || \strpos($config->apiUrl, "\0") !== false
                    || \strpos($config->redact, "\0") !== false || \strpos($config->identityKeyFile, "\0") !== false) {
                    return false;
                }
                $redacting = \trim($config->redact) !== '' || \trim($config->identityKeyFile) !== '';
                $this->ffi = \FFI::cdef(self::API . ($redacting ? "\n" . self::REDACTING : ''), $config->nativeLibrary);
                $this->sender = $redacting
                    ? $this->ffi->ember_sender_get_redacting($config->keyFile, 'service', $config->node, null,
                        \trim($config->apiUrl), $config->redact, $config->identityKeyFile)
                    : $this->ffi->ember_sender_get($config->keyFile, 'service', $config->node, null,
                        \trim($config->apiUrl));
            }
            return $this->sender !== null
                && $this->ffi->ember_sender_push($this->sender, $submission, \strlen($submission)) === 1;
        } catch (\Throwable $e) {
            return false;
        }
    }
}
