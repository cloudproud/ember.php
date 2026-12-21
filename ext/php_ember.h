#ifndef PHP_EMBER_H
#define PHP_EMBER_H

extern zend_module_entry ember_module_entry;
#define phpext_ember_ptr &ember_module_entry

#define PHP_EMBER_VERSION "0.1.0"

/* A trusted proxy network of ember.trusted_proxies. */
typedef struct {
	unsigned char addr[16];
	int family; /* 4 or 16: the address length */
	int bits;
} ember_net;

/* What ember.actor names. */
enum { ACTOR_NONE, ACTOR_CLIENT_ADDRESS, ACTOR_HEADER, ACTOR_COOKIE };

/* One live composition and one observed call per request. Never retain bare string addresses. */
typedef struct {
	const zend_execute_data *frame;
	const zend_op *consumer;
	size_t prefix;
	zend_string *path;
	zend_execute_data *call;
	const char *resolution;
	int64_t ts;
	uint32_t line;
	unsigned int count;
} ember_read;

/* Only the shared object is loaded at PHP startup. Its sender belongs to the individual worker. */
typedef struct {
	void *library;
	void *(*create)(const char *, const char *, const char *, const char *);
	int (*push)(void *, const unsigned char *, size_t);
	void (*destroy)(void *);
	char *path;
	char *key_file;
	char *node;
	pid_t pid;
	void *sender;
} ember_native;

ZEND_BEGIN_MODULE_GLOBALS(ember)
	/* php.ini */
	bool enabled;
	char *socket;
	char *key_file;
	char *node;
	char *native_library;
	zend_long capture_limit;
	char *trusted_proxies;
	bool cli;
	bool read_provenance;
	ember_net *nets;
	uint32_t nets_len;
	char *actor_ini;
	int actor_kind;
	char actor_key[133]; /* the header's CGI variable (HTTP_X_API_KEY) or the cookie's name, unterminated */
	size_t actor_key_len;

	/* this process */
	zend_long sent;
	zend_long dropped;
	zend_long read_untracked;
	int fd;
	bool standalone_startup;
	ember_native native;
	time_t logged_at;          /* when a drop was last logged */
	zend_long logged_dropped; /* `dropped` when it was */
	unsigned char *buf;

	/* this request */
	bool standalone;
	bool native_ready;
	bool http;  /* an HTTP request: its event is submitted at its end */
	bool watch; /* calls and compiles are submitted as `php` events */
	bool busy;  /* building an event: calls it makes are not events */
	char request[33]; /* private Ember trace ID (Event.request), or "" when inactive */
	zval server; /* $_SERVER as the server passed it */
	zend_string *operation; /* script or CLI operation, also used by watched calls */
	zend_string *route_operation; /* HTTP only: NULL when unset, empty when the router found no match */
	zend_string *principal;
	zend_string *actor; /* the actor ember.actor read or ember_set_actor set */
	int64_t start_ms;
	zend_long out_bytes;
	bool in_headers; /* the SAPI is sending header lines */
	bool sampled;
	char trace_id[33]; /* external traceparent metadata on the HTTP event only */
	char client[48];
	ember_read read;
ZEND_END_MODULE_GLOBALS(ember)

ZEND_EXTERN_MODULE_GLOBALS(ember)
#define EMBER_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(ember, v)

#if defined(ZTS) && defined(COMPILE_DL_EMBER)
ZEND_TSRMLS_CACHE_EXTERN()
#endif

#endif
