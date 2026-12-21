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
                    || \strpos($config->nativeLibrary, "\0") !== false || \strpos($config->apiUrl, "\0") !== false) {
                    return false;
                }
                $this->ffi = \FFI::cdef(self::API, $config->nativeLibrary);
                $this->sender = $this->ffi->ember_sender_get($config->keyFile, 'service', $config->node, null,
                    \trim($config->apiUrl));
            }
            return $this->sender !== null
                && $this->ffi->ember_sender_push($this->sender, $submission, \strlen($submission)) === 1;
        } catch (\Throwable $e) {
            return false;
        }
    }
}
