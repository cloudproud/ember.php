<?php

namespace Ember;

/**
 * How a {@see Client} submits and maps requests (docs/contract.md, "Sensors"). The PHP 8 named arguments
 * read best: `new Config(socket: '/run/ember/ember.sock', trustedProxies: ['10.0.0.0/8'])`.
 */
final class Config
{
    /** @var bool false: the client captures and sends nothing */
    public $enabled;
    /** @var string the service's agent socket (a unix datagram socket) */
    public $socket;
    /** @var int body bytes captured per request */
    public $captureLimit;
    /** @var string[] networks (`10.0.0.0/8`, or one address) whose forwarding headers name the client */
    public $trustedProxies;
    /** @var string the `service.name` of the spans' resource */
    public $service;
    /**
     * @var string the service's actor key, as `ember.actor` writes it: `client_address`, `header:NAME`,
     * `cookie:NAME`, or '' for none (anything else reads none). The `http` event carries its raw value as `actor`,
     * at most 256 bytes; {@see Client::setActor()} replaces it for a request.
     */
    public $actor;
    /** @var string absolute path of the connection key file; set with $node for standalone mode */
    public $keyFile;
    /** @var string standalone service node name */
    public $node;
    /** @var string absolute path of the shared standalone producer */
    public $nativeLibrary;
    /** @var string private local directory prepared by the pure PHP worker */
    public $phpQueue;
    /** @var string edge API URL replacing the connection key's; '' uses the key's */
    public $apiUrl;
    /**
     * @var string rules for the values the native library removes before hashing and sealing (docs/contract.md,
     * "Redaction"). The agent and the pure PHP worker take their own.
     */
    public $redact;
    /** @var string absolute path of the HMAC key for users, client addresses and actors; applies where $redact does */
    public $identityKeyFile;
    /**
     * @var string the request header in which a proxy of $trustedProxies passes the JA4 digest of the client's TLS
     * handshake, such as `Client-JA4`; '' for none. The proxy must overwrite what a client sends under that name.
     */
    public $ja4Header;
    /**
     * @var bool whether to observe which records the database gave and changed, and for whom ({@see Client::setPerson()},
     *     {@see Client::watch()}). Names, forms and keyed hashes of it leave the host, no value.
     */
    public $access;
    /** @var string[] tables a framework keeps for itself, such as `sessions`: statements about them are not observed */
    public $frameworkTables;

    /**
     * @param string[]|string $trustedProxies a list, or comma-separated as `ember.trusted_proxies` writes them
     * @param string[]|string $frameworkTables likewise, as `ember.framework_tables` writes them
     */
    public function __construct(
        string $socket = '/run/ember/ember.sock',
        int $captureLimit = 65536,
        $trustedProxies = [],
        bool $enabled = true,
        string $service = 'unknown_service:php',
        string $actor = '',
        string $keyFile = '',
        string $node = '',
        string $nativeLibrary = '/opt/ember/libember_native.so',
        string $phpQueue = '',
        string $apiUrl = '',
        string $redact = '',
        string $identityKeyFile = '',
        string $ja4Header = '',
        bool $access = true,
        $frameworkTables = []
    ) {
        $this->socket = $socket;
        $this->captureLimit = \max(0, $captureLimit);
        $this->trustedProxies = \is_array($trustedProxies) ? $trustedProxies : \explode(',', (string) $trustedProxies);
        $this->enabled = $enabled;
        $this->service = $service;
        $this->actor = $actor;
        $this->keyFile = $keyFile;
        $this->node = $node;
        $this->nativeLibrary = $nativeLibrary;
        $this->phpQueue = $phpQueue;
        $this->apiUrl = $apiUrl;
        $this->redact = $redact;
        $this->identityKeyFile = $identityKeyFile;
        $this->ja4Header = $ja4Header;
        $this->access = $access;
        $this->frameworkTables = \is_array($frameworkTables) ? $frameworkTables : \explode(',', (string) $frameworkTables);
    }

    /**
     * The settings of php.ini (get_cfg_var, so `.htaccess` and `ini_set()` cannot change them): `ember.enabled`,
     * `ember.socket`, `ember.capture_limit`, `ember.trusted_proxies`, `ember.actor`, `ember.key_file`, `ember.node`,
     * `ember.native_library`, `ember.php_queue`, `ember.api_url`, `ember.redact`, `ember.identity_key_file`,
     * `ember.ja4_header`, `ember.access` and `ember.framework_tables`, with the defaults above when unset.
     */
    public static function fromIni(): self
    {
        $socket = \get_cfg_var('ember.socket');
        $library = \get_cfg_var('ember.native_library');
        return new self(
            \is_string($socket) && $socket !== '' ? $socket : '/run/ember/ember.sock',
            self::quantity(\get_cfg_var('ember.capture_limit'), 65536),
            (string) \get_cfg_var('ember.trusted_proxies'),
            self::flag(\get_cfg_var('ember.enabled'), true),
            'unknown_service:php',
            (string) \get_cfg_var('ember.actor'),
            (string) \get_cfg_var('ember.key_file'),
            (string) \get_cfg_var('ember.node'),
            $library === false ? '/opt/ember/libember_native.so' : $library,
            (string) \get_cfg_var('ember.php_queue'),
            (string) \get_cfg_var('ember.api_url'),
            (string) \get_cfg_var('ember.redact'),
            (string) \get_cfg_var('ember.identity_key_file'),
            (string) \get_cfg_var('ember.ja4_header'),
            self::flag(\get_cfg_var('ember.access'), true),
            (string) \get_cfg_var('ember.framework_tables')
        );
    }

    /** A php.ini boolean as PHP reads it; $default when unset. */
    private static function flag($v, bool $default): bool
    {
        if (!\is_string($v)) {
            return $default;
        }
        $v = \strtolower(\trim($v));
        return $v === 'on' || $v === 'yes' || $v === 'true' || (int) $v !== 0;
    }

    /** A php.ini integer, with an optional K, M or G suffix; $default when unset or invalid. */
    private static function quantity($v, int $default): int
    {
        if (!\is_string($v) || !\preg_match('/^\s*(-?\d+)\s*([kKmMgG]?)\s*$/', $v, $m)) {
            return $default;
        }
        $shift = ['' => 0, 'k' => 10, 'm' => 20, 'g' => 30][\strtolower($m[2])];
        return (int) $m[1] << $shift;
    }
}
