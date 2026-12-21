/*
 * ember: the PHP sensor (ADR 0011). Maps each request onto an `http` event and calls of watched functions and
 * compiles onto `php` events (docs/contract.md, "PHP HTTP mapping", "PHP mapping (`php`)"), and submits them to
 * the agent socket or standalone producer without waiting for delivery or changing the response ("Sensor submissions").
 */

#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include "php.h"
#include "php_ini.h"
#include "SAPI.h"
#include "ext/standard/info.h"
#include "zend_exceptions.h"
#include "zend_observer.h"
#include "zend_smart_str.h"
#if PHP_VERSION_ID >= 80200
# include "ext/random/php_random.h"
#else
# include "ext/standard/php_random.h"
#endif
#include "php_ember.h"
#include <dlfcn.h>
#if defined(__has_include)
# if __has_include("ext/mysqlnd/mysqlnd.h")
/* mysqlnd's connection, for the server a mysqli link reached */
#  include "ext/mysqlnd/mysqlnd.h"
#  define EMBER_MYSQLND 1
#  ifndef RTLD_DEFAULT
#   define RTLD_DEFAULT ((void *) 0)
#  endif
# endif
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

ZEND_DECLARE_MODULE_GLOBALS(ember)

#define G(v) EMBER_G(v)

/* The largest datagram a sensor sends (docs/contract.md, "Sensor submissions"). */
#define MAX_SUBMISSION 196608
/* `php` event argument values are cut to this many bytes. */
#define ARG_LIMIT 1024
/* Event.actor is cut to this many bytes (after UTF-8 replacement), at a UTF-8 boundary. */
#define ACTOR_LIMIT 256

enum { ENCODING_PAIRS = 1, ENCODING_JSON = 2, ENCODING_FORM = 3, ENCODING_MULTIPART = 4 };

/* ---- protobuf writer ------------------------------------------------------------------------------------------ */

/* A submission being encoded into G(buf). `over` is set once it no longer fits; nothing is written after that. */
typedef struct {
	unsigned char *b;
	size_t n;
	bool over;
} ew;

static bool w_room(ew *w, size_t len)
{
	if (w->over || len > MAX_SUBMISSION - w->n) {
		w->over = true;
		return false;
	}
	return true;
}

static void w_raw(ew *w, const void *p, size_t len)
{
	if (w_room(w, len)) {
		memcpy(w->b + w->n, p, len);
		w->n += len;
	}
}

static size_t varint_put(unsigned char *t, uint64_t v)
{
	size_t i = 0;
	while (v > 0x7f) {
		t[i++] = (unsigned char) (v | 0x80);
		v >>= 7;
	}
	t[i++] = (unsigned char) v;
	return i;
}

static void w_varint(ew *w, uint64_t v)
{
	unsigned char t[10];
	w_raw(w, t, varint_put(t, v));
}

static void w_tag(ew *w, uint32_t field, int wire)
{
	w_varint(w, (uint64_t) field << 3 | wire);
}

static void w_uint(ew *w, uint32_t field, uint64_t v)
{
	if (v) {
		w_tag(w, field, 0);
		w_varint(w, v);
	}
}

/* Opens an embedded message: its length is reserved in 3 bytes (MAX_SUBMISSION < 2^21) and fixed by w_close. */
static size_t w_open(ew *w, uint32_t field)
{
	w_tag(w, field, 2);
	size_t at = w->n;
	w_raw(w, "\0\0\0", 3);
	return at;
}

static void w_close(ew *w, size_t at)
{
	if (w->over) {
		return;
	}
	size_t len = w->n - at - 3;
	unsigned char t[10];
	size_t vn = varint_put(t, len);
	memmove(w->b + at + vn, w->b + at + 3, len);
	memcpy(w->b + at, t, vn);
	w->n = at + vn + len;
}

static void w_bytes(ew *w, uint32_t field, const char *p, size_t len)
{
	if (len) {
		w_tag(w, field, 2);
		w_varint(w, len);
		w_raw(w, p, len);
	}
}

/* Length of the valid UTF-8 sequence at s, or 0 when its first byte starts none (as Go's utf8.DecodeRune). */
static size_t utf8_seq(const unsigned char *s, size_t n)
{
	unsigned char c = s[0];
	unsigned char lo = 0x80, hi = 0xbf;
	size_t len;
	if (c < 0x80) {
		return 1;
	} else if (c >= 0xc2 && c <= 0xdf) {
		len = 2;
	} else if (c >= 0xe0 && c <= 0xef) {
		len = 3;
		if (c == 0xe0) {
			lo = 0xa0;
		} else if (c == 0xed) {
			hi = 0x9f;
		}
	} else if (c >= 0xf0 && c <= 0xf4) {
		len = 4;
		if (c == 0xf0) {
			lo = 0x90;
		} else if (c == 0xf4) {
			hi = 0x8f;
		}
	} else {
		return 0;
	}
	if (n < len || s[1] < lo || s[1] > hi) {
		return 0;
	}
	for (size_t i = 2; i < len; i++) {
		if (s[i] < 0x80 || s[i] > 0xbf) {
			return 0;
		}
	}
	return len;
}

/* Header names arrive as CGI variables (`X_REQUEST_ID`): lowercased, with `_` read as `-`. */
static inline unsigned char header_fold(unsigned char c)
{
	return c == '_' ? '-' : (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

/* Writes a string field, each byte that is not part of valid UTF-8 replaced by U+FFFD; `fold` applies header_fold. */
static void w_str_ex(ew *w, uint32_t field, const char *str, size_t len, bool fold)
{
	const unsigned char *s = (const unsigned char *) str;
	size_t out = 0;
	if (!len) {
		return;
	}
	for (size_t i = 0; i < len;) {
		size_t k = utf8_seq(s + i, len - i);
		out += k ? k : 3;
		i += k ? k : 1;
	}
	w_tag(w, field, 2);
	w_varint(w, out);
	if (!w_room(w, out)) {
		return;
	}
	unsigned char *d = w->b + w->n;
	for (size_t i = 0; i < len;) {
		size_t k = utf8_seq(s + i, len - i);
		if (!k) {
			*d++ = 0xef;
			*d++ = 0xbf;
			*d++ = 0xbd;
			i++;
		} else if (fold) {
			for (; k; k--) {
				*d++ = header_fold(s[i++]);
			}
		} else {
			memcpy(d, s + i, k);
			d += k;
			i += k;
		}
	}
	w->n += out;
}

static void w_str(ew *w, uint32_t field, const char *s, size_t len)
{
	w_str_ex(w, field, s, len, false);
}

static void w_zstr(ew *w, uint32_t field, const zend_string *s)
{
	if (s) {
		w_str(w, field, ZSTR_VAL(s), ZSTR_LEN(s));
	}
}

/* Writes Event.actor: the longest prefix of whole sequences whose UTF-8 replacement fits ACTOR_LIMIT (Go capActor). */
static void w_actor(ew *w, const zend_string *s)
{
	if (!s) {
		return;
	}
	const unsigned char *p = (const unsigned char *) ZSTR_VAL(s);
	size_t len = ZSTR_LEN(s), i = 0, out = 0;
	while (i < len) {
		size_t k = utf8_seq(p + i, len - i);
		if (out + (k ? k : 3) > ACTOR_LIMIT) {
			break;
		}
		out += k ? k : 3;
		i += k ? k : 1;
	}
	w_str(w, 17, ZSTR_VAL(s), i);
}

static void w_pair(ew *w, const char *k, size_t kn, const char *v, size_t vn)
{
	size_t at = w_open(w, 4);
	w_str(w, 1, k, kn);
	w_str(w, 2, v, vn);
	w_close(w, at);
}

/* Starts a Part: name, source_wide and encoding. */
static size_t w_part(ew *w, const char *name, bool source_wide, int encoding)
{
	size_t at = w_open(w, 9);
	w_str(w, 1, name, strlen(name));
	w_uint(w, 2, source_wide);
	w_uint(w, 3, (uint64_t) encoding);
	return at;
}

/* Starts a submission: the version byte. */
static void w_start(ew *w)
{
	if (!G(buf)) {
		G(buf) = pemalloc(MAX_SUBMISSION, 1);
	}
	w->b = G(buf);
	w->n = 0;
	w->over = false;
	w_raw(w, "\x01", 1);
}

/* Starts a submission of an event: the version byte and the Submission's `event` field. */
static size_t w_begin(ew *w)
{
	w_start(w);
	return w_open(w, 1);
}

/* ---- submission ----------------------------------------------------------------------------------------------- */

static bool standalone(void)
{
	return (G(key_file) && *G(key_file)) || (G(node) && *G(node));
}

/* Load local code at startup, never from a watched call. No threads, key reads or enrollment before prefork. */
static void native_load(ember_native *n)
{
	if (!G(key_file) || *G(key_file) != '/' || !G(node) || !*G(node)
		|| !G(native_library) || *G(native_library) != '/') {
		return;
	}
	n->library = dlopen(G(native_library), RTLD_NOW | RTLD_LOCAL);
	if (!n->library) {
		return;
	}
	n->create = dlsym(n->library, "ember_sender_new");
	n->push = dlsym(n->library, "ember_sender_push");
	n->destroy = dlsym(n->library, "ember_sender_free");
	if (!n->create || !n->push || !n->destroy) {
		dlclose(n->library);
		n->library = NULL;
		return;
	}
	n->path = pestrdup(G(native_library), 1);
	n->key_file = pestrdup(G(key_file), 1);
	n->node = pestrdup(G(node), 1);
}

/* Never route a virtual host's submissions through another service's sender. */
static bool native_matches(const ember_native *n)
{
	return n->library && G(native_library) && !strcmp(n->path, G(native_library))
		&& G(key_file) && !strcmp(n->key_file, G(key_file)) && G(node) && !strcmp(n->node, G(node));
}

static bool native_push(ember_native *n, const ew *w)
{
	pid_t pid = getpid();
	if (!n->sender || n->pid != pid) {
		/* A child of pcntl_fork has no sender thread. Never use or destroy the inherited handle. */
		n->pid = pid;
		n->sender = n->create(n->key_file, "service", n->node, NULL);
		if (!n->sender) {
			G(native_ready) = false;
			return false;
		}
	}
	return n->push(n->sender, w->b, w->n) == 1;
}

static void native_close(ember_native *n)
{
	if (n->library) {
		if (n->sender && n->pid == getpid()) {
			n->destroy(n->sender);
		}
		dlclose(n->library);
		pefree(n->path, 1);
		pefree(n->key_file, 1);
		pefree(n->node, 1);
	}
}

/* Counts a dropped submission; logs at most once a minute per process, with the drops since the last log. */
static void drop(const char *why)
{
	time_t now = time(NULL);
	G(dropped)++;
	if (now - G(logged_at) >= 60) {
		char msg[512];
		snprintf(msg, sizeof msg, "ember: dropped " ZEND_LONG_FMT " submissions to %s since the last report: %s",
			G(dropped) - G(logged_dropped), G(standalone) ? "standalone producer" : G(socket), why);
		php_log_err(msg);
		G(logged_at) = now;
		G(logged_dropped) = G(dropped);
	}
}

/* The two paths are exclusive: a standalone failure must not put plaintext on an agent socket. */
static bool submit(ew *w)
{
	if (w->over) {
		drop("submission too large");
		return false;
	}
	if (G(standalone)) {
		if (!G(native_ready) || !native_push(&G(native), w)) {
			drop("producer unavailable or queue full");
			return false;
		}
		G(sent)++;
		return true;
	}
	struct sockaddr_un addr;
	size_t plen = G(socket) ? strlen(G(socket)) : 0;
	if (!plen || plen >= sizeof addr.sun_path) {
		drop("invalid socket path");
		return false;
	}
	if (G(fd) < 0) {
		G(fd) = socket(AF_UNIX, SOCK_DGRAM, 0);
		if (G(fd) < 0) {
			drop(strerror(errno));
			return false;
		}
		fcntl(G(fd), F_SETFD, FD_CLOEXEC);
		fcntl(G(fd), F_SETFL, fcntl(G(fd), F_GETFL) | O_NONBLOCK);
	}
	memset(&addr, 0, sizeof addr);
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, G(socket), plen);
	if (sendto(G(fd), w->b, w->n, MSG_DONTWAIT, (struct sockaddr *) &addr, sizeof addr) != (ssize_t) w->n) {
		drop(strerror(errno));
		return false;
	}
	G(sent)++;
	return true;
}

enum { SIGNAL_REQUEST_START = 1, SIGNAL_REQUEST_END = 2, SIGNAL_DATABASE_CONNECTION = 3 };

/*
 * Sends a Submission's `signal` for this request instead of an event; requires a private Ember trace ID. `connection`
 * and `server` are those of SIGNAL_DATABASE_CONNECTION (0 and empty otherwise).
 */
static void submit_signal(int signal, uint64_t connection, const char *server, size_t server_len)
{
	ew w;
	if (!G(request)[0]) {
		return;
	}
	w_start(&w);
	size_t at = w_open(&w, 3);
	w_uint(&w, 1, (uint64_t) signal);
	w_str(&w, 2, G(request), strlen(G(request)));
	w_uint(&w, 3, connection);
	w_str(&w, 4, server, server_len);
	w_close(&w, at);
	submit(&w);
}

/* ---- addresses (Go: edge/sdk/go/client.go) ------------------------------------------------------------------------- */

/* Reads an address as netip.ParseAddr does (an IPv6 zone is dropped); returns 4, 16 or 0. */
static int parse_ip(const char *s, size_t n, unsigned char out[16])
{
	char tmp[256];
	if (!n || n >= sizeof tmp || memchr(s, 0, n)) {
		return 0;
	}
	memcpy(tmp, s, n);
	tmp[n] = 0;
	if (memchr(tmp, ':', n)) {
		char *zone = strchr(tmp, '%');
		if (zone) {
			if (!zone[1]) {
				return 0;
			}
			*zone = 0;
		}
		return inet_pton(AF_INET6, tmp, out) == 1 ? 16 : 0;
	}
	return inet_pton(AF_INET, tmp, out) == 1 ? 4 : 0;
}

static bool is_space(unsigned char c)
{
	return c == ' ' || (c >= '\t' && c <= '\r');
}

static void trim_space(const char **s, size_t *n)
{
	while (*n && is_space((unsigned char) **s)) {
		(*s)++, (*n)--;
	}
	while (*n && is_space((unsigned char) (*s)[*n - 1])) {
		(*n)--;
	}
}

/* ASCII case-insensitive comparison of n bytes. */
static bool ascii_ieq(const char *a, const char *b, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		unsigned char x = (unsigned char) a[i], y = (unsigned char) b[i];
		if ((x >= 'A' && x <= 'Z' ? x + 32 : x) != (y >= 'A' && y <= 'Z' ? y + 32 : y)) {
			return false;
		}
	}
	return true;
}

/* Go strconv.ParseUint(s, 10, 16). */
static bool valid_port(const char *s, size_t n)
{
	unsigned long v = 0;
	if (!n) {
		return false;
	}
	for (size_t i = 0; i < n; i++) {
		if (s[i] < '0' || s[i] > '9') {
			return false;
		}
		v = v * 10 + (unsigned long) (s[i] - '0');
		if (v > 65535) {
			return false;
		}
	}
	return true;
}

/*
 * Reads an address with an optional port, as peers and forwarding headers write it (Go parseAddr): `192.0.2.1`,
 * `192.0.2.1:80`, `2001:db8::1`, `[2001:db8::1]:80`, optionally quoted. IPv4-mapped IPv6 addresses become IPv4.
 */
static int parse_addr(const char *s, size_t n, unsigned char out[16])
{
	trim_space(&s, &n);
	while (n && *s == '"') {
		s++, n--;
	}
	while (n && s[n - 1] == '"') {
		n--;
	}
	int fam = parse_ip(s, n, out);
	if (!fam) {
		const char *colon = NULL;
		for (size_t i = n; i > 0; i--) {
			if (s[i - 1] == ':') {
				colon = s + i - 1;
				break;
			}
		}
		if (colon && valid_port(colon + 1, (size_t) (s + n - colon - 1))) {
			size_t hn = (size_t) (colon - s);
			if (hn >= 2 && s[0] == '[' && s[hn - 1] == ']') {
				fam = parse_ip(s + 1, hn - 2, out);
				fam = fam == 16 ? 16 : 0;
			} else {
				fam = parse_ip(s, hn, out);
				fam = fam == 4 ? 4 : 0;
			}
		}
		if (!fam && n >= 2 && s[0] == '[' && s[n - 1] == ']') {
			fam = parse_ip(s + 1, n - 2, out);
		}
	}
	if (fam == 16) {
		static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
		if (!memcmp(out, mapped, 12)) {
			memmove(out, out + 12, 4);
			fam = 4;
		}
	}
	return fam;
}

/* The canonical text form (Go netip.Addr.String). */
static void format_ip(const unsigned char *a, int fam, char *out)
{
	if (fam == 4) {
		sprintf(out, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
		return;
	}
	unsigned g[8];
	int zs = 0, ze = 0;
	for (int i = 0; i < 8; i++) {
		g[i] = (unsigned) a[2 * i] << 8 | a[2 * i + 1];
	}
	for (int i = 0; i < 8; i++) {
		int j = i;
		while (j < 8 && !g[j]) {
			j++;
		}
		if (j - i >= 2 && j - i > ze - zs) {
			zs = i;
			ze = j;
		}
	}
	for (int i = 0; i < 8; i++) {
		if (ze > zs && i == zs) {
			*out++ = ':';
			*out++ = ':';
			i = ze;
			if (i >= 8) {
				break;
			}
		} else if (i > 0) {
			*out++ = ':';
		}
		out += sprintf(out, "%x", g[i]);
	}
	*out = 0;
}

/* The longest server address (docs/contract.md, "Server addresses"). */
#define SERVER_MAX 512

/*
 * Writes the server address of a TCP connection to `host` (a DNS name, an IPv4 address, or an IPv6 address, bare or
 * in brackets) and `port` into out (SERVER_MAX + 1 bytes) in its canonical form: a lower-case name without trailing
 * dot, an IPv4 address (also for an IPv4-mapped one), or a bracketed RFC 5952 IPv6 address, then `:PORT`. Returns its
 * length, or 0 when these name no server.
 */
static size_t tcp_server(char *out, const char *host, size_t n, unsigned long port)
{
	unsigned char ip[16];
	char text[64];
	if (!port || port > 65535 || !n) {
		return 0;
	}
	bool bracketed = n >= 2 && host[0] == '[' && host[n - 1] == ']';
	int fam = bracketed ? parse_ip(host + 1, n - 2, ip) : parse_ip(host, n, ip);
	if (bracketed && fam != 16) {
		return 0;
	}
	if (fam == 16) {
		static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
		if (!memcmp(ip, mapped, 12)) {
			memmove(ip, ip + 12, 4);
			fam = 4;
		}
	}
	if (fam) {
		format_ip(ip, fam, text);
		return (size_t) snprintf(out, SERVER_MAX + 1, fam == 16 ? "[%s]:%lu" : "%s:%lu", text, port);
	}
	if (host[n - 1] == '.') {
		n--;
	}
	if (!n || n > 253 || host[0] == '.') {
		return 0;
	}
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char) host[i];
		if (c >= 'A' && c <= 'Z') {
			c = (unsigned char) (c - 'A' + 'a');
		}
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
			(c == '.' && i + 1 < n && host[i + 1] != '.'))) {
			return 0;
		}
		out[i] = (char) c;
	}
	return n + (size_t) snprintf(out + n, SERVER_MAX + 1 - n, ":%lu", port);
}

/*
 * Writes the server address of a unix socket connection (`unix:PATH`; `suffix`, when given, is appended to `path`:
 * a PostgreSQL client names the socket's directory) into out (SERVER_MAX + 1 bytes). Returns its length, or 0 when
 * the path is not absolute or the address too long.
 */
static size_t unix_server(char *out, const char *path, size_t n, const char *suffix)
{
	if (!n || path[0] != '/' || memchr(path, 0, n) || n > SERVER_MAX) {
		return 0;
	}
	int len = snprintf(out, SERVER_MAX + 1, "unix:%.*s%s", (int) n, path, suffix ? suffix : "");
	return len > 0 && len <= SERVER_MAX ? (size_t) len : 0;
}

/* A network of ember.trusted_proxies: `192.0.2.0/24`, `2001:db8::/32`, or one address. */
static bool parse_net(const char *s, size_t n, ember_net *net)
{
	trim_space(&s, &n);
	const char *slash = memchr(s, '/', n);
	size_t an = slash ? (size_t) (slash - s) : n;
	if (memchr(s, '%', an)) {
		return false;
	}
	net->family = parse_ip(s, an, net->addr);
	if (!net->family) {
		return false;
	}
	int max = net->family * 8;
	net->bits = max;
	if (slash) {
		const char *b = slash + 1;
		size_t bn = n - an - 1;
		if (!bn || bn > 3) {
			return false;
		}
		net->bits = 0;
		for (size_t i = 0; i < bn; i++) {
			if (b[i] < '0' || b[i] > '9') {
				return false;
			}
			net->bits = net->bits * 10 + (b[i] - '0');
		}
		if (net->bits > max) {
			return false;
		}
	}
	for (int i = 0; i < net->family; i++) {
		int keep = net->bits - i * 8;
		net->addr[i] &= keep >= 8 ? 0xff : keep <= 0 ? 0 : (unsigned char) (0xff << (8 - keep));
	}
	return true;
}

static bool is_trusted(const unsigned char *a, int fam)
{
	for (uint32_t i = 0; i < G(nets_len); i++) {
		const ember_net *net = &G(nets)[i];
		int full = net->bits / 8, rest = net->bits % 8;
		if (net->family != fam || memcmp(net->addr, a, (size_t) full)) {
			continue;
		}
		if (!rest || !((net->addr[full] ^ a[full]) & (0xff << (8 - rest)))) {
			return true;
		}
	}
	return false;
}

static ZEND_INI_MH(OnUpdateTrustedProxies)
{
	if (OnUpdateString(entry, new_value, mh_arg1, mh_arg2, mh_arg3, stage) != SUCCESS) {
		return FAILURE;
	}
	const char *s = ZSTR_VAL(new_value), *end = s + ZSTR_LEN(new_value);
	uint32_t count = 1;
	for (const char *p = s; p < end; p++) {
		count += *p == ',';
	}
	if (G(nets)) {
		pefree(G(nets), 1);
	}
	G(nets) = pemalloc(sizeof(ember_net) * count, 1);
	G(nets_len) = 0;
	while (s < end) {
		const char *comma = memchr(s, ',', (size_t) (end - s));
		const char *e = comma ? comma : end;
		const char *t = s;
		while (t < e && is_space((unsigned char) *t)) {
			t++;
		}
		if (t < e) {
			if (parse_net(s, (size_t) (e - s), &G(nets)[G(nets_len)])) {
				G(nets_len)++;
			} else {
				char msg[512];
				snprintf(msg, sizeof msg, "ember: ember.trusted_proxies: ignoring \"%.*s\", not a network",
					(int) (e - s > 128 ? 128 : e - s), s);
				php_log_err(msg);
			}
		}
		s = e + 1;
	}
	return SUCCESS;
}

/* ---- actor --------------------------------------------------------------------------------------------------- */

/* An HTTP token character (RFC 9110): what header and cookie names are made of. */
static bool is_tchar(unsigned char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		|| (c && strchr("!#$%&'*+-.^_`|~", c));
}

/*
 * ember.actor: "" (none), `client_address`, `header:NAME` (kept as its CGI variable, `HTTP_X_API_KEY`) or
 * `cookie:NAME`. Anything else is logged and reads none.
 */
static ZEND_INI_MH(OnUpdateActor)
{
	if (OnUpdateString(entry, new_value, mh_arg1, mh_arg2, mh_arg3, stage) != SUCCESS) {
		return FAILURE;
	}
	const char *s = ZSTR_VAL(new_value);
	size_t n = ZSTR_LEN(new_value);
	G(actor_kind) = ACTOR_NONE;
	G(actor_key_len) = 0;
	if (!n) {
		return SUCCESS;
	}
	if (n == 14 && !memcmp(s, "client_address", 14)) {
		G(actor_kind) = ACTOR_CLIENT_ADDRESS;
		return SUCCESS;
	}
	int kind = n > 7 && !memcmp(s, "header:", 7) ? ACTOR_HEADER : n > 7 && !memcmp(s, "cookie:", 7) ? ACTOR_COOKIE : 0;
	const char *name = s + 7;
	size_t nn = n - 7, prefix = kind == ACTOR_HEADER ? 5 : 0;
	bool ok = kind && prefix + nn < sizeof G(actor_key);
	for (size_t i = 0; ok && i < nn; i++) {
		ok = is_tchar((unsigned char) name[i]);
	}
	if (!ok) {
		char msg[512];
		snprintf(msg, sizeof msg, "ember: ember.actor: ignoring \"%.*s\", not client_address, header:NAME or "
			"cookie:NAME", (int) (n > 128 ? 128 : n), s);
		php_log_err(msg);
		return SUCCESS;
	}
	if (kind == ACTOR_HEADER) {
		memcpy(G(actor_key), "HTTP_", 5);
		for (size_t i = 0; i < nn; i++) {
			unsigned char c = (unsigned char) name[i];
			G(actor_key)[5 + i] = c == '-' ? '_' : (c >= 'a' && c <= 'z') ? (char) (c - 32) : (char) c;
		}
	} else {
		memcpy(G(actor_key), name, nn);
	}
	G(actor_key_len) = prefix + nn;
	G(actor_kind) = kind;
	return SUCCESS;
}

/* Go net/http validCookieValueByte. */
static bool cookie_value_byte(unsigned char c)
{
	return c >= 0x20 && c < 0x7f && c != '"' && c != ';' && c != '\\';
}

/*
 * The value of the cookie `name` in a Cookie header (Go Request.Cookie): the first valid cookie of that name, one
 * pair of surrounding double quotes removed; NULL when there is none.
 */
static zend_string *cookie_value(const zend_string *header, const char *name, size_t name_len)
{
	const char *p = ZSTR_VAL(header), *end = p + ZSTR_LEN(header);
	while (p < end) {
		const char *semi = memchr(p, ';', (size_t) (end - p));
		const char *part = p;
		size_t pn = (size_t) ((semi ? semi : end) - p);
		p = semi ? semi + 1 : end;
		trim_space(&part, &pn);
		const char *eq = memchr(part, '=', pn);
		size_t kn = eq ? (size_t) (eq - part) : pn;
		if (kn != name_len || memcmp(part, name, kn)) {
			continue;
		}
		const char *v = eq ? eq + 1 : "";
		size_t vn = eq ? pn - kn - 1 : 0;
		if (vn > 1 && v[0] == '"' && v[vn - 1] == '"') {
			v++;
			vn -= 2;
		}
		bool valid = true;
		for (size_t i = 0; valid && i < vn; i++) {
			valid = cookie_value_byte((unsigned char) v[i]);
		}
		if (valid) {
			return zend_string_init(v, vn, 0);
		}
	}
	return NULL;
}

/* ---- request ------------------------------------------------------------------------------------------------- */

/* A variable the server passed for this request, as the server passed it. */
static zend_string *server_var(const char *name, size_t len)
{
	if (Z_TYPE(G(server)) != IS_ARRAY) {
		return NULL;
	}
	zval *z = zend_hash_str_find(Z_ARRVAL(G(server)), name, len);
	if (!z) {
		return NULL;
	}
	ZVAL_DEREF(z);
	return Z_TYPE_P(z) == IS_STRING ? Z_STR_P(z) : NULL;
}
#define SERVER_VAR(name) server_var(name, sizeof(name) - 1)

static int hexval(unsigned char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/*
 * Percent-decodes s into out (at least n bytes); `plus` reads `+` as a space (a query). A string with an invalid
 * escape is kept as it is (Go queryUnescape).
 */
static size_t unescape(const char *s, size_t n, char *out, bool plus)
{
	size_t o = 0;
	for (size_t i = 0; i < n; i++) {
		if (s[i] == '%') {
			if (i + 2 >= n) {
				memcpy(out, s, n);
				return n;
			}
			int h = hexval((unsigned char) s[i + 1]), l = hexval((unsigned char) s[i + 2]);
			if (h < 0 || l < 0) {
				memcpy(out, s, n);
				return n;
			}
			out[o++] = (char) (h << 4 | l);
			i += 2;
		} else if (plus && s[i] == '+') {
			out[o++] = ' ';
		} else {
			out[o++] = s[i];
		}
	}
	return o;
}

/* The request path: REQUEST_URI before any `?`. */
static void request_path(const char **p, size_t *n)
{
	zend_string *uri = SERVER_VAR("REQUEST_URI");
	*p = uri ? ZSTR_VAL(uri) : "";
	*n = uri ? ZSTR_LEN(uri) : 0;
	const char *q = memchr(*p, '?', *n);
	if (q) {
		*n = (size_t) (q - *p);
	}
}

/* The value of the last `for` parameter of a Forwarded element, or "" when it has none (Go forwardedFor). */
static void forwarded_for(const char **s, size_t *n)
{
	const char *p = *s, *end = *s + *n;
	*s = "";
	*n = 0;
	for (;;) {
		const char *semi = memchr(p, ';', (size_t) (end - p));
		const char *pair = p;
		size_t pn = (size_t) ((semi ? semi : end) - p);
		trim_space(&pair, &pn);
		const char *eq = memchr(pair, '=', pn);
		size_t name = eq ? (size_t) (eq - pair) : pn;
		if (name == 3 && ascii_ieq(pair, "for", 3)) {
			*s = eq ? eq + 1 : "";
			*n = eq ? pn - name - 1 : 0;
		}
		if (!semi) {
			return;
		}
		p = semi + 1;
	}
}

/* The client: the peer, or the address its trusted proxies forwarded (Go clientAddress). */
static void client_address(void)
{
	unsigned char a[16], h[16];
	zend_string *peer = SERVER_VAR("REMOTE_ADDR");
	int fam = peer ? parse_addr(ZSTR_VAL(peer), ZSTR_LEN(peer), a) : 0;
	if (!fam) {
		return;
	}
	if (G(nets_len) && is_trusted(a, fam)) {
		/* the `for` parameters of Forwarded when present, else X-Forwarded-For; walked from the last back */
		zend_string *fwd = SERVER_VAR("HTTP_FORWARDED");
		bool forwarded = fwd != NULL;
		if (!forwarded) {
			fwd = SERVER_VAR("HTTP_X_FORWARDED_FOR");
		}
		const char *s = fwd ? ZSTR_VAL(fwd) : NULL;
		size_t end = fwd ? ZSTR_LEN(fwd) : 0;
		while (fwd) {
			size_t b = end;
			while (b > 0 && s[b - 1] != ',') {
				b--;
			}
			const char *hop = s + b;
			size_t hn = end - b;
			if (forwarded) {
				forwarded_for(&hop, &hn);
			}
			int hf = parse_addr(hop, hn, h);
			if (!hf) {
				break;
			}
			memcpy(a, h, 16);
			fam = hf;
			if (!is_trusted(a, fam) || b == 0) {
				break;
			}
			end = b - 1;
		}
	}
	format_ip(a, fam, G(client));
}

/* The actor ember.actor names, read from the request as the server passed it, before any masking. */
static void read_actor(void)
{
	zend_string *v;
	switch (G(actor_kind)) {
	case ACTOR_CLIENT_ADDRESS:
		if (G(client)[0]) {
			G(actor) = zend_string_init(G(client), strlen(G(client)), 0);
		}
		break;
	case ACTOR_HEADER:
		if ((v = server_var(G(actor_key), G(actor_key_len)))) {
			G(actor) = zend_string_copy(v);
		}
		break;
	case ACTOR_COOKIE:
		if ((v = SERVER_VAR("HTTP_COOKIE"))) {
			G(actor) = cookie_value(v, G(actor_key), G(actor_key_len));
		}
		break;
	}
}

/* The trace of a valid W3C traceparent header (Go traceParent). */
static void trace_parent(void)
{
	zend_string *tp = SERVER_VAR("HTTP_TRACEPARENT");
	if (!tp) {
		return;
	}
	const char *s = ZSTR_VAL(tp);
	size_t n = ZSTR_LEN(tp);
	trim_space(&s, &n);
	const char *f[4] = {0};
	size_t fl[4] = {0}, nf = 0;
	for (const char *p = s, *end = s + n;;) {
		const char *d = memchr(p, '-', (size_t) (end - p));
		if (nf < 4) {
			f[nf] = p;
			fl[nf] = (size_t) ((d ? d : end) - p);
		}
		nf++;
		if (!d) {
			break;
		}
		p = d + 1;
	}
	if (nf < 4 || fl[0] != 2 || !memcmp(f[0], "ff", 2) || fl[1] != 32 || fl[2] != 16 || fl[3] != 2) {
		return;
	}
	if (!memcmp(f[0], "00", 2) && nf != 4) {
		return;
	}
	for (int i = 0; i < 4; i++) {
		for (size_t j = 0; j < fl[i]; j++) {
			if (!((f[i][j] >= '0' && f[i][j] <= '9') || (f[i][j] >= 'a' && f[i][j] <= 'f'))) {
				return;
			}
		}
	}
	if (strspn(f[1], "0") >= 32 || strspn(f[2], "0") >= 16) {
		return;
	}
	memcpy(G(trace_id), f[1], 32);
	G(trace_id)[32] = 0;
	G(sampled) = hexval((unsigned char) f[3][1]) & 1;
}

static bool is_http_request(void)
{
	return SG(request_info).request_method && strcmp(sapi_module.name, "cli") && strcmp(sapi_module.name, "phpdbg");
}

/* The original method and the route or script (or the path when the server names no script). */
static zend_string *http_operation(zend_string *script)
{
	smart_str op = {0};
	zend_string *method = SERVER_VAR("REQUEST_METHOD");
	if (method) {
		for (size_t i = 0; i < ZSTR_LEN(method); i++) {
			unsigned char c = (unsigned char) ZSTR_VAL(method)[i];
			smart_str_appendc(&op, c >= 'a' && c <= 'z' ? c - 32 : c);
		}
	}
	smart_str_appendc(&op, ' ');
	if (script && ZSTR_LEN(script)) {
		smart_str_append(&op, script);
	} else {
		const char *p;
		size_t n;
		request_path(&p, &n);
		smart_str_alloc(&op, n, 0);
		ZSTR_LEN(op.s) += unescape(p, n, ZSTR_VAL(op.s) + ZSTR_LEN(op.s), false);
	}
	smart_str_0(&op);
	return smart_str_extract(&op);
}

/* A routed HTTP request with no watched calls never needs the script operation. */
static zend_string *script_operation(void)
{
	if (!G(operation)) {
		G(operation) = http_operation(SERVER_VAR("SCRIPT_NAME"));
	}
	return G(operation);
}

static int64_t now_ms(void)
{
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (int64_t) tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

/* A random UUIDv4 in canonical form; false when no randomness is available. */
static bool new_id(char out[37])
{
	static const char hex[] = "0123456789abcdef";
	unsigned char u[16];
	if (php_random_bytes_silent(u, sizeof u) != SUCCESS) {
		return false;
	}
	u[6] = (u[6] & 0x0f) | 0x40;
	u[8] = (u[8] & 0x3f) | 0x80;
	for (int i = 0, o = 0; i < 16; i++) {
		if (i == 4 || i == 6 || i == 8 || i == 10) {
			out[o++] = '-';
		}
		out[o++] = hex[u[i] >> 4];
		out[o++] = hex[u[i] & 15];
	}
	out[36] = 0;
	return true;
}

/* Start the private Ember trace independently of any incoming traceparent or request ID. */
static void start_request(void)
{
	static const char hex[] = "0123456789abcdef";
	unsigned char u[16];
	if (php_random_bytes_silent(u, sizeof u) != SUCCESS || !memcmp(u, (unsigned char[16]){0}, sizeof u)) {
		drop("no randomness for a trace ID");
		return;
	}
	for (int i = 0; i < 16; i++) {
		G(request)[2 * i] = hex[u[i] >> 4];
		G(request)[2 * i + 1] = hex[u[i] & 15];
	}
	G(request)[32] = 0;
	submit_signal(SIGNAL_REQUEST_START, 0, NULL, 0);
}

/* ---- http event ---------------------------------------------------------------------------------------------- */

typedef struct {
	const char *name; /* after HTTP_ */
	size_t len;
	zend_string *value;
} header;

static int header_cmp(const header *a, const header *b)
{
	size_t n = a->len < b->len ? a->len : b->len;
	for (size_t i = 0; i < n; i++) {
		int d = header_fold((unsigned char) a->name[i]) - header_fold((unsigned char) b->name[i]);
		if (d) {
			return d;
		}
	}
	return a->len < b->len ? -1 : a->len > b->len;
}

typedef struct {
	char id[37];
	zend_string *request_id;
	header *headers;
	size_t headers_len;
	const char *query;
	size_t query_len;
	char *path;
	size_t path_len;
	int encoding;
	char *data;
	size_t data_len;
	bool truncated;
	uint64_t size;
	zend_long status;
} http_event;

/* How the body is decoded, from its Content-Type (Go bodyEncoding). */
static int body_encoding(zend_string *ct)
{
	if (!ct) {
		return 0;
	}
	const char *s = ZSTR_VAL(ct);
	size_t n = ZSTR_LEN(ct);
	const char *semi = memchr(s, ';', n);
	if (semi) {
		n = (size_t) (semi - s);
	}
	trim_space(&s, &n);
	for (size_t i = 0; i + 4 <= n; i++) {
		if (ascii_ieq(s + i, "json", 4)) {
			return ENCODING_JSON;
		}
	}
	if (n == 33 && ascii_ieq(s, "application/x-www-form-urlencoded", 33)) {
		return ENCODING_FORM;
	}
	if (n >= 10 && ascii_ieq(s, "multipart/", 10)) {
		return ENCODING_MULTIPART;
	}
	return 0;
}

/* Content-Length as a decimal, or -1. */
static int64_t content_length(void)
{
	zend_string *cl = SERVER_VAR("CONTENT_LENGTH");
	int64_t v = 0;
	if (!cl || !ZSTR_LEN(cl) || ZSTR_LEN(cl) > 18) {
		return -1;
	}
	for (size_t i = 0; i < ZSTR_LEN(cl); i++) {
		char c = ZSTR_VAL(cl)[i];
		if (c < '0' || c > '9') {
			return -1;
		}
		v = v * 10 + (c - '0');
	}
	return v;
}

/*
 * The body: a prefix up to the capture limit from the request body stream (php://input), read on from the server
 * when the script did not read it all, and its size. Multipart bodies PHP consumed itself: only Content-Length.
 */
static void read_body(http_event *ev)
{
	int64_t cl = content_length();
	size_t limit = G(capture_limit) > 0 ? (size_t) G(capture_limit) : 0;
	ev->encoding = body_encoding(SERVER_VAR("CONTENT_TYPE"));
	if (ev->encoding == ENCODING_MULTIPART) {
		ev->size = cl > 0 ? (uint64_t) cl : 0;
		ev->truncated = ev->size > limit;
		return;
	}
	size_t want = (limit < MAX_SUBMISSION ? limit : MAX_SUBMISSION) + 1, got = 0;
	ev->data = emalloc(want);
	php_stream *body = SG(request_info).request_body;
	if (body) {
		php_stream_seek(body, 0, SEEK_SET);
		while (got < want) {
			ssize_t r = php_stream_read(body, ev->data + got, want - got);
			if (r <= 0) {
				break;
			}
			got += (size_t) r;
		}
	}
	while (got < want && !SG(post_read)) {
		size_t r = sapi_read_post_block(ev->data + got, want - got);
		if (!r) {
			break;
		}
		got += r;
	}
	if (cl < 0) {
		/* without a length, the size is what the body holds */
		char rest[8192];
		while (!SG(post_read) && sapi_read_post_block(rest, sizeof rest)) {
		}
	}
	int64_t seen = SG(read_post_bytes) > (int64_t) got ? SG(read_post_bytes) : (int64_t) got;
	ev->size = (uint64_t) (cl > seen ? cl : seen);
	ev->data_len = got < limit ? got : limit;
	ev->truncated = ev->size > limit;
}

static void collect_headers(http_event *ev)
{
	zend_array *server = Z_ARRVAL(G(server));
	zend_string *key;
	zval *val;
	bool has_type = false, has_length = false;
	ev->headers = safe_emalloc(zend_hash_num_elements(server) + 2, sizeof(header), 0);
	ZEND_HASH_FOREACH_STR_KEY_VAL(server, key, val) {
		ZVAL_DEREF(val);
		if (!key || Z_TYPE_P(val) != IS_STRING || ZSTR_LEN(key) <= 5 || memcmp(ZSTR_VAL(key), "HTTP_", 5)) {
			continue;
		}
		header *h = &ev->headers[ev->headers_len++];
		h->name = ZSTR_VAL(key) + 5;
		h->len = ZSTR_LEN(key) - 5;
		h->value = Z_STR_P(val);
		has_type |= zend_string_equals_literal(key, "HTTP_CONTENT_TYPE");
		has_length |= zend_string_equals_literal(key, "HTTP_CONTENT_LENGTH");
	} ZEND_HASH_FOREACH_END();
	/* Servers pass these two apart from HTTP_*; some pass both. */
	zend_string *v;
	if (!has_type && (v = SERVER_VAR("CONTENT_TYPE")) && ZSTR_LEN(v)) {
		ev->headers[ev->headers_len++] = (header) {"CONTENT_TYPE", 12, v};
	}
	if (!has_length && (v = SERVER_VAR("CONTENT_LENGTH")) && ZSTR_LEN(v)) {
		ev->headers[ev->headers_len++] = (header) {"CONTENT_LENGTH", 14, v};
	}
	for (size_t i = 1; i < ev->headers_len; i++) {
		header h = ev->headers[i];
		size_t j = i;
		while (j > 0 && header_cmp(&ev->headers[j - 1], &h) > 0) {
			ev->headers[j] = ev->headers[j - 1];
			j--;
		}
		ev->headers[j] = h;
	}
}

static void encode_query(ew *w, const char *q, size_t n, char *scratch)
{
	const char *end = q + n;
	while (q < end) {
		const char *amp = memchr(q, '&', (size_t) (end - q));
		const char *pe = amp ? amp : end;
		if (pe > q) {
			const char *eq = memchr(q, '=', (size_t) (pe - q));
			const char *ke = eq ? eq : pe;
			size_t at = w_open(w, 4);
			w_str(w, 1, scratch, unescape(q, (size_t) (ke - q), scratch, true));
			if (eq) {
				w_str(w, 2, scratch, unescape(eq + 1, (size_t) (pe - eq - 1), scratch, true));
			}
			w_close(w, at);
		}
		q = pe + 1;
	}
}

static void encode_http(ew *w, http_event *ev, bool with_data, char *scratch)
{
	size_t event = w_begin(w), part;
	char num[24];
	if (ev->request_id) {
		w_zstr(w, 1, ev->request_id);
	} else {
		w_str(w, 1, ev->id, 36);
	}
	w_uint(w, 2, (uint64_t) G(start_ms));
	w_str(w, 3, G(trace_id), strlen(G(trace_id)));
	w_uint(w, 5, G(sampled));
	w_str(w, 6, "http", 4);
	if (G(route_operation) && ZSTR_LEN(G(route_operation))) {
		w_zstr(w, 7, G(route_operation));
	} else {
		w_zstr(w, 7, script_operation());
		w_uint(w, 8, G(route_operation) && (ev->status == 404 || ev->status == 405));
	}

	part = w_part(w, "path", false, ENCODING_PAIRS);
	w_pair(w, "uri", 3, ev->path, ev->path_len);
	w_close(w, part);

	part = w_part(w, "query", false, ENCODING_PAIRS);
	encode_query(w, ev->query, ev->query_len, scratch);
	w_close(w, part);

	part = w_part(w, "header", true, ENCODING_PAIRS);
	for (size_t i = 0; i < ev->headers_len; i++) {
		const header *h = &ev->headers[i];
		size_t at = w_open(w, 4);
		w_str_ex(w, 1, h->name, h->len, true);
		if ((h->len == 13 && ascii_ieq(h->name, "AUTHORIZATION", 13))
			|| (h->len == 6 && ascii_ieq(h->name, "COOKIE", 6))) {
			/* credential masking: the value's byte length as received */
			w_str(w, 2, num, (size_t) snprintf(num, sizeof num, "%zu", ZSTR_LEN(h->value)));
		} else {
			w_zstr(w, 2, h->value);
		}
		w_close(w, at);
	}
	w_close(w, part);

	part = w_part(w, "body", false, ev->encoding);
	if (with_data) {
		w_bytes(w, 5, ev->data, ev->data_len);
	}
	w_uint(w, 6, ev->truncated);
	w_uint(w, 7, ev->size);
	w_close(w, part);

	part = w_part(w, "response", false, ENCODING_PAIRS);
	w_pair(w, "status", 6, num, (size_t) snprintf(num, sizeof num, ZEND_LONG_FMT, ev->status));
	w_pair(w, "size", 4, num, (size_t) snprintf(num, sizeof num, ZEND_LONG_FMT, G(out_bytes)));
	w_uint(w, 8, 1); /* ORIGIN_SERVICE */
	w_close(w, part);

	w_str(w, 10, G(client), strlen(G(client)));
	w_zstr(w, 11, G(principal));
	w_str(w, 12, G(request), strlen(G(request)));
	w_actor(w, G(actor));
	w_close(w, event);
}

static void submit_http(void)
{
	http_event ev = {0};
	ew w;
	const char *path;
	size_t path_len;

	ev.request_id = SERVER_VAR("HTTP_X_REQUEST_ID");
	if (ev.request_id && !ZSTR_LEN(ev.request_id)) {
		ev.request_id = NULL;
	}
	if (!ev.request_id && !new_id(ev.id)) {
		drop("no randomness for an id");
		return;
	}
	request_path(&path, &path_len);
	zend_string *uri = SERVER_VAR("REQUEST_URI");
	if (uri && path_len < ZSTR_LEN(uri)) {
		ev.query = path + path_len + 1;
		ev.query_len = ZSTR_LEN(uri) - path_len - 1;
	}
	ev.path = emalloc(path_len + ev.query_len + 1);
	ev.path_len = unescape(path, path_len, ev.path, false);
	collect_headers(&ev);
	read_body(&ev);
	ev.status = SG(sapi_headers).http_response_code ? SG(sapi_headers).http_response_code : 200;

	/* the query is decoded pair by pair into the space after the path */
	encode_http(&w, &ev, true, ev.path + ev.path_len);
	if (w.over) {
		encode_http(&w, &ev, false, ev.path + ev.path_len);
	}
	submit(&w);

	efree(ev.path);
	efree(ev.headers);
	if (ev.data) {
		efree(ev.data);
	}
}

/* ---- php events ---------------------------------------------------------------------------------------------- */

/* The resolved path of the user code file running the frame ex or its nearest caller (eval'd code excluded). */
static zend_string *caller_file(zend_execute_data *ex)
{
	for (; ex; ex = ex->prev_execute_data) {
		if (ex->func && ZEND_USER_CODE(ex->func->type) && ex->func->op_array.type != ZEND_EVAL_CODE) {
			return ex->func->op_array.filename;
		}
	}
	return NULL;
}

typedef struct {
	const char *key;
	const char *value;
	size_t len;
} arg;

static void submit_php(const char *operation, const arg *args, int args_len, zend_string *caller, int64_t ts, bool scope)
{
	char id[37];
	ew w;
	if (!new_id(id)) {
		drop("no randomness for an id");
		return;
	}
	size_t event = w_begin(&w), part;
	w_str(&w, 1, id, 36);
	w_uint(&w, 2, (uint64_t) ts);
	w_str(&w, 6, "php", 3);
	w_str(&w, 7, operation, strlen(operation));

	part = w_part(&w, scope ? "scope" : "args", false, ENCODING_PAIRS);
	for (int i = 0; i < args_len; i++) {
		w_pair(&w, args[i].key, strlen(args[i].key), args[i].value, args[i].len > ARG_LIMIT ? ARG_LIMIT : args[i].len);
	}
	if (scope) {
		w_uint(&w, 8, 1); /* ORIGIN_SERVICE */
	}
	w_close(&w, part);

	zend_string *script = script_operation();
	part = w_part(&w, "request", false, ENCODING_PAIRS);
	w_pair(&w, "operation", 9, ZSTR_VAL(script), ZSTR_LEN(script));
	w_close(&w, part);

	part = w_part(&w, "caller", false, ENCODING_PAIRS);
	w_pair(&w, "file", 4, caller ? ZSTR_VAL(caller) : "", caller ? ZSTR_LEN(caller) : 0);
	w_close(&w, part);

	w_str(&w, 10, G(client), strlen(G(client)));
	if (G(http)) {
		w_zstr(&w, 11, G(principal));
	}
	w_str(&w, 12, G(request), strlen(G(request)));
	w_actor(&w, G(actor));
	w_close(&w, event);
	submit(&w);
}

/* Appends a scalar argument as PHP would convert it; arrays, objects and null append nothing. */
static void append_scalar(smart_str *s, zval *z)
{
	ZVAL_DEREF(z);
	switch (Z_TYPE_P(z)) {
		case IS_STRING:
			smart_str_append(s, Z_STR_P(z));
			break;
		case IS_LONG:
			smart_str_append_long(s, Z_LVAL_P(z));
			break;
		case IS_DOUBLE:
			smart_str_append_printf(s, "%.*G", (int) EG(precision), Z_DVAL_P(z));
			break;
		case IS_TRUE:
			smart_str_appendc(s, '1');
			break;
	}
}

/* Appends the elements of an array argument joined with single spaces. */
static void append_joined(smart_str *s, zval *z, bool space_first)
{
	zval *v;
	ZVAL_DEREF(z);
	if (Z_TYPE_P(z) != IS_ARRAY) {
		return;
	}
	ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(z), v) {
		if (space_first) {
			smart_str_appendc(s, ' ');
		}
		space_first = true;
		append_scalar(s, v);
	} ZEND_HASH_FOREACH_END();
}

static bool arg_long(zval *z, zend_long *out)
{
	double d;
	ZVAL_DEREF(z);
	switch (Z_TYPE_P(z)) {
		case IS_LONG:
			*out = Z_LVAL_P(z);
			return true;
		case IS_DOUBLE:
			*out = zend_dval_to_lval(Z_DVAL_P(z));
			return true;
		case IS_STRING:
			switch (is_numeric_string(Z_STRVAL_P(z), Z_STRLEN_P(z), out, &d, false)) {
				case IS_LONG:
					return true;
				case IS_DOUBLE:
					*out = zend_dval_to_lval(d);
					return true;
			}
	}
	return false;
}

/* An fopen mode that writes: `w`, `a`, `x`, `c` or `+`. */
static bool writes(const char *mode, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (mode[i] && strchr("waxc+", mode[i])) {
			return true;
		}
	}
	return false;
}

/* A path PHP opens through a URL wrapper (php_stream_locate_url_wrapper): `scheme://…` or `data:…`. */
static bool is_url(const char *p, size_t n)
{
	size_t i = 0;
	while (i < n && (isalnum((unsigned char) p[i]) || p[i] == '+' || p[i] == '-' || p[i] == '.')) {
		i++;
	}
	return i < n && p[i] == ':' && i > 1 && ((n - i >= 3 && p[i + 1] == '/' && p[i + 2] == '/') ||
		(i == 4 && !memcmp(p, "data", 4)));
}

/* The effective URL of a curl handle (curl_getinfo), or NULL. */
static zend_string *curl_url(zval *handle)
{
	zval args[2], ret;
	ZVAL_DEREF(handle);
	if (Z_TYPE_P(handle) != IS_OBJECT || !zend_string_equals_literal(Z_OBJCE_P(handle)->name, "CurlHandle") ||
		EG(exception)) {
		return NULL;
	}
	zend_function *fn = zend_hash_str_find_ptr(EG(function_table), ZEND_STRL("curl_getinfo"));
	if (!fn) {
		return NULL;
	}
	ZVAL_COPY_VALUE(&args[0], handle);
	ZVAL_LONG(&args[1], 0x100001); /* CURLINFO_EFFECTIVE_URL */
	ZVAL_UNDEF(&ret);
	zend_call_known_function(fn, NULL, NULL, &ret, 2, args, NULL);
	if (EG(exception)) {
		zend_clear_exception();
	}
	if (Z_TYPE(ret) == IS_STRING) {
		return Z_STR(ret);
	}
	zval_ptr_dtor(&ret);
	return NULL;
}

#define WATCHED(X) \
	X(exec) X(shell_exec) X(system) X(passthru) X(popen) X(proc_open) X(pcntl_exec) X(mail) X(file_put_contents) \
	X(move_uploaded_file) X(unlink) X(mkdir) X(chmod) X(fopen) X(rename) X(copy) X(symlink) X(fsockopen) \
	X(pfsockopen) X(stream_socket_client) X(curl_exec) X(file_get_contents)

enum {
#define X(name) W_##name,
	WATCHED(X)
#undef X
	W_COUNT
};

static const char *const watched_names[] = {
#define X(name) #name,
	WATCHED(X)
#undef X
};

static zval *call_arg(zend_execute_data *ex, uint32_t i)
{
	if (i >= ZEND_CALL_NUM_ARGS(ex)) {
		return NULL;
	}
	zval *z = ZEND_CALL_ARG(ex, i + 1);
	ZVAL_DEREF(z);
	return Z_TYPE_P(z) == IS_UNDEF ? NULL : z;
}

/* ---- optional local read provenance --------------------------------------------------------------------------- */

#define READ_PATH_LIMIT 4096
#define READ_EVENT_LIMIT 64

/* Compare identity, never text, against PHP's original GET array, not the script's mutable $_GET. Bound even
 * the number of hash slots scanned. Interned strings can be shared by unrelated producers. */
static bool original_get_string(zend_string *s)
{
	zval *get = &PG(http_globals)[TRACK_VARS_GET], *entry;
	if (ZSTR_IS_INTERNED(s) || !ZSTR_LEN(s) || Z_TYPE_P(get) != IS_ARRAY || Z_ARRVAL_P(get)->nNumUsed > 16) {
		return false;
	}
	ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(get), entry) {
		if (Z_TYPE_P(entry) == IS_STRING && Z_STR_P(entry) == s) {
			return true;
		}
	} ZEND_HASH_FOREACH_END();
	return false;
}

/* Only follow a literal absolute directory and a string, with no conversions or intervening opcodes. Zend still
 * evaluates the expression. Observe its actual result just before assignment or passing it as an argument. */
static int observe_concat(zend_execute_data *execute_data)
{
	const zend_op *op = EX(opline), *next = op + 1;
	if (!G(http) || !G(read_provenance) || G(busy) || G(read).count >= READ_EVENT_LIMIT ||
		EX(func)->type != ZEND_USER_FUNCTION || op->op1_type != IS_CONST || op->result_type != IS_TMP_VAR ||
		next >= EX(func)->op_array.opcodes + EX(func)->op_array.last) {
		return ZEND_USER_OPCODE_DISPATCH;
	}
	if (next->opcode == ZEND_ASSIGN) {
		if (next->op2_type != IS_TMP_VAR || next->op2.var != op->result.var) {
			return ZEND_USER_OPCODE_DISPATCH;
		}
	} else if ((next->opcode != ZEND_SEND_VAL && next->opcode != ZEND_SEND_VAL_EX) ||
		next->op1_type != IS_TMP_VAR || next->op1.var != op->result.var) {
		return ZEND_USER_OPCODE_DISPATCH;
	}
	zval *left = RT_CONSTANT(op, op->op1);
	if (Z_TYPE_P(left) != IS_STRING || Z_STRLEN_P(left) < 2 || Z_STRLEN_P(left) >= READ_PATH_LIMIT ||
		Z_STRVAL_P(left)[0] != '/' || Z_STRVAL_P(left)[Z_STRLEN_P(left) - 1] != '/') {
		return ZEND_USER_OPCODE_DISPATCH;
	}
	zval *right = zend_get_zval_ptr(op, op->op2_type, &op->op2, execute_data);
	if (right && Z_TYPE_P(right) == IS_STRING && Z_STRLEN_P(right) < READ_PATH_LIMIT - Z_STRLEN_P(left) &&
		original_get_string(Z_STR_P(right))) {
		if (G(read).path) {
			zend_string_release(G(read).path);
			G(read).path = NULL;
		}
		G(read).frame = execute_data;
		G(read).consumer = next;
		G(read).prefix = Z_STRLEN_P(left);
	}
	return ZEND_USER_OPCODE_DISPATCH;
}

static int observe_consumer(zend_execute_data *execute_data)
{
	if (G(read).frame == execute_data && G(read).consumer == EX(opline)) {
		const zend_op *op = EX(opline);
		G(read).frame = NULL;
		G(read).consumer = NULL;
		zval *result = EX_VAR(op->opcode == ZEND_ASSIGN ? op->op2.var : op->op1.var);
		if (Z_TYPE_P(result) == IS_STRING && Z_STRLEN_P(result) > G(read).prefix &&
			Z_STRLEN_P(result) < READ_PATH_LIMIT && !ZSTR_IS_INTERNED(Z_STR_P(result))) {
			G(read).path = zend_string_copy(Z_STR_P(result));
		}
	}
	return ZEND_USER_OPCODE_DISPATCH;
}

static const struct {
	uint8_t opcode;
	user_opcode_handler_t handler;
} read_hooks[] = {
	{ZEND_CONCAT, observe_concat}, {ZEND_FAST_CONCAT, observe_concat}, {ZEND_ASSIGN, observe_consumer},
	{ZEND_SEND_VAL, observe_consumer}, {ZEND_SEND_VAL_EX, observe_consumer},
};

static void read_handlers(bool install)
{
	size_t n = sizeof read_hooks / sizeof *read_hooks;
	if (install) {
		/* Do not displace another extension or cause OPcache to disable JIT. Before 8.4 JIT defaults to
		 * tracing with no buffer; from 8.4 it defaults to disabled with a nonzero buffer. */
		char *jit, *buffer;
		bool disabled = cfg_get_string("opcache.jit", &jit) == SUCCESS ?
			!strcasecmp(jit, "disable") : PHP_VERSION_ID >= 80400;
		bool empty = cfg_get_string("opcache.jit_buffer_size", &buffer) == SUCCESS ?
			!strcmp(buffer, "0") : PHP_VERSION_ID < 80400;
		if (!disabled && !empty) {
			return;
		}
		for (size_t i = 0; i < n; i++) {
			if (zend_get_user_opcode_handler(read_hooks[i].opcode)) {
				return;
			}
		}
	}
	for (size_t i = 0; i < n; i++) {
		if (install || zend_get_user_opcode_handler(read_hooks[i].opcode) == read_hooks[i].handler) {
			zend_set_user_opcode_handler(read_hooks[i].opcode, install ? read_hooks[i].handler : NULL);
		}
	}
}

/* Normalize an absolute path into components, each followed by '/'. The initial slash pays for the final one.
 * No filesystem queries: symlinks, mounts and the identity of the opened object remain unknown. */
static size_t lexical_path(const char *s, size_t n, char *out)
{
	size_t len = 0;
	for (size_t i = 1; i < n; i++) {
		size_t start = i;
		while (i < n && s[i] != '/') {
			i++;
		}
		size_t size = i - start;
		if (!size || (size == 1 && s[start] == '.')) {
			continue;
		}
		if (size == 2 && s[start] == '.' && s[start + 1] == '.') {
			if (len) {
				len--;
				while (len && out[len - 1] != '/') {
					len--;
				}
			}
		} else {
			memcpy(out + len, s + start, size);
			len += size;
			out[len++] = '/';
		}
	}
	return len;
}

static const char *read_resolution(zend_string *path, size_t prefix)
{
	char root[READ_PATH_LIMIT], full[READ_PATH_LIMIT];
	if (memchr(ZSTR_VAL(path), '\0', ZSTR_LEN(path))) {
		return "unknown";
	}
	size_t n = lexical_path(ZSTR_VAL(path), prefix, root);
	size_t len = lexical_path(ZSTR_VAL(path), ZSTR_LEN(path), full);
	return len >= n && !memcmp(root, full, n) ? "inside" : "outside";
}

static void begin_read(zend_execute_data *ex, zval *arg, int64_t ts)
{
	ember_read *r = &G(read);
	if (!arg || Z_TYPE_P(arg) != IS_STRING || Z_STR_P(arg) != r->path || r->call || r->count >= READ_EVENT_LIMIT) {
		G(read_untracked)++;
		return;
	}
	r->count++;
	r->call = ex;
	r->ts = ts;
	r->resolution = read_resolution(r->path, r->prefix);
	zend_execute_data *caller = ex->prev_execute_data;
	r->line = caller && caller->func && caller->func->type == ZEND_USER_FUNCTION && caller->opline ?
		caller->opline->lineno : 0;
}

static void end_read(zend_execute_data *ex, zval *ret)
{
	ember_read *r = &G(read);
	if (r->call != ex) {
		return;
	}
	r->call = NULL;
	const char *outcome = "unknown";
	if (ret && !EG(exception)) {
		if (Z_TYPE_P(ret) == IS_STRING) {
			outcome = "success";
		} else if (Z_TYPE_P(ret) == IS_FALSE) {
			outcome = "failure";
		}
	}
	char line[16];
	arg scope[] = {
		{"origin", "get_concat", 10},
		{"resolution", r->resolution, strlen(r->resolution)},
		{"outcome", outcome, strlen(outcome)},
		{"line", line, (size_t) snprintf(line, sizeof line, "%u", r->line)},
	};
	G(busy) = true;
	submit_php("file_get_contents", scope, 4, caller_file(ex->prev_execute_data), r->ts, true);
	G(busy) = false;
}

/* A call of a watched function, as it starts. */
static void on_call(int kind, zend_execute_data *ex)
{
	if (!G(watch) || G(busy)) {
		return;
	}
	G(busy) = true;
	int64_t ts = now_ms();
	smart_str a = {0}, b = {0};
	arg args[2];
	int n = 0;
	zval *a0 = call_arg(ex, 0), *a1 = call_arg(ex, 1);
	zend_string *url = NULL;
	zend_long l;
	char oct[32];

	switch (kind) {
		case W_exec: case W_shell_exec: case W_system: case W_passthru: case W_popen:
			if (a0) {
				append_scalar(&a, a0);
			}
			args[n++] = (arg) {"command", NULL, 0};
			break;
		case W_proc_open:
			if (a0 && Z_TYPE_P(a0) == IS_ARRAY) {
				append_joined(&a, a0, false);
			} else if (a0) {
				append_scalar(&a, a0);
			}
			args[n++] = (arg) {"command", NULL, 0};
			break;
		case W_pcntl_exec:
			if (a0) {
				append_scalar(&a, a0);
			}
			if (a1) {
				append_joined(&a, a1, true);
			}
			args[n++] = (arg) {"command", NULL, 0};
			break;
		case W_mail: {
			zval *params = call_arg(ex, 4);
			if (a0) {
				append_scalar(&a, a0);
			}
			args[n++] = (arg) {"to", NULL, 0};
			if (params) {
				append_scalar(&b, params);
				args[n++] = (arg) {"params", NULL, 0};
			}
			break;
		}
		case W_file_put_contents: case W_unlink: case W_mkdir:
			if (a0) {
				append_scalar(&a, a0);
			}
			args[n++] = (arg) {"path", NULL, 0};
			break;
		case W_move_uploaded_file:
			if (a1) {
				append_scalar(&a, a1);
			}
			args[n++] = (arg) {"path", NULL, 0};
			break;
		case W_chmod:
			if (a0) {
				append_scalar(&a, a0);
			}
			args[n++] = (arg) {"path", NULL, 0};
			if (a1 && arg_long(a1, &l)) {
				/* octal, as Go strconv.FormatInt(mode, 8) */
				unsigned long long u = l < 0 ? 0 - (unsigned long long) l : (unsigned long long) l;
				size_t at = sizeof oct;
				do {
					oct[--at] = (char) ('0' + (u & 7));
					u >>= 3;
				} while (u);
				if (l < 0) {
					oct[--at] = '-';
				}
				smart_str_appendl(&b, oct + at, sizeof oct - at);
				args[n++] = (arg) {"mode", NULL, 0};
			}
			break;
		case W_fopen:
			if (a0) {
				append_scalar(&a, a0);
			}
			if (a1) {
				append_scalar(&b, a1);
			}
			if (!(a.s && is_url(ZSTR_VAL(a.s), ZSTR_LEN(a.s))) && !(b.s && writes(ZSTR_VAL(b.s), ZSTR_LEN(b.s)))) {
				goto done;
			}
			args[n++] = (arg) {"path", NULL, 0};
			args[n++] = (arg) {"mode", NULL, 0};
			break;
		case W_file_get_contents:
			if (!a0 || Z_TYPE_P(a0) != IS_STRING || !is_url(Z_STRVAL_P(a0), Z_STRLEN_P(a0))) {
				if (G(http) && G(read_provenance)) {
					begin_read(ex, a0, ts);
				}
				goto done;
			}
			append_scalar(&a, a0);
			args[n++] = (arg) {"path", NULL, 0};
			break;
		case W_rename: case W_copy: case W_symlink:
			if (a1) {
				append_scalar(&a, a1);
			}
			if (a0) {
				append_scalar(&b, a0);
			}
			args[n++] = (arg) {"path", NULL, 0};
			args[n++] = (arg) {"from", NULL, 0};
			break;
		case W_fsockopen: case W_pfsockopen: case W_stream_socket_client:
			if (a0) {
				append_scalar(&a, a0);
			}
			args[n++] = (arg) {"address", NULL, 0};
			if (kind != W_stream_socket_client && a1 && arg_long(a1, &l) && l != -1) {
				smart_str_append_long(&b, l);
				args[n++] = (arg) {"port", NULL, 0};
			}
			break;
		case W_curl_exec:
			url = a0 ? curl_url(a0) : NULL;
			args[n++] = (arg) {"url", NULL, 0};
			break;
	}
	smart_str_0(&a);
	smart_str_0(&b);
	if (n > 0) {
		args[0].value = url ? ZSTR_VAL(url) : a.s ? ZSTR_VAL(a.s) : "";
		args[0].len = url ? ZSTR_LEN(url) : a.s ? ZSTR_LEN(a.s) : 0;
	}
	if (n > 1) {
		args[1].value = b.s ? ZSTR_VAL(b.s) : "";
		args[1].len = b.s ? ZSTR_LEN(b.s) : 0;
	}
	submit_php(watched_names[kind], args, n, caller_file(ex->prev_execute_data), ts, false);
done:
	smart_str_free(&a);
	smart_str_free(&b);
	if (url) {
		zend_string_release(url);
	}
	G(busy) = false;
}

/*
 * The database connects: once one returned a connected link, the server's id of the connection and the server it
 * reached are signaled as a database connection of this request, without sending a statement. mysqli: the thread id
 * of the handshake (`mysqli_thread_id`) and mysqlnd's host, port or socket; pgsql: the backend pid (`pg_get_pid`) and
 * `pg_host`/`pg_port`. A reused persistent link is signaled again; a connect of an extension not loaded never runs.
 */
enum { LINK_RETURNED, LINK_FIRST_ARG, LINK_THIS };
enum { DB_MYSQLI, DB_PGSQL };

static const struct {
	const char *scope; /* lowercase class name, or NULL for a function */
	const char *name;
	int link;
	int db;
} connects[] = {
	{NULL, "mysqli_connect", LINK_RETURNED, DB_MYSQLI},
	{NULL, "mysqli_real_connect", LINK_FIRST_ARG, DB_MYSQLI},
	{"mysqli", "__construct", LINK_THIS, DB_MYSQLI},
	{"mysqli", "connect", LINK_THIS, DB_MYSQLI},
	{"mysqli", "real_connect", LINK_THIS, DB_MYSQLI},
	{NULL, "pg_connect", LINK_RETURNED, DB_PGSQL},
	{NULL, "pg_pconnect", LINK_RETURNED, DB_PGSQL},
};
#define CONNECTS (sizeof connects / sizeof *connects)

/* Calls the function `name` with the link as its one argument into ret (UNDEF when it is missing or threw). */
static void call_on_link(const char *name, size_t len, zval *link, zval *ret)
{
	zend_function *fn = zend_hash_str_find_ptr(EG(function_table), name, len);
	ZVAL_UNDEF(ret);
	if (!fn) {
		return;
	}
	zend_call_known_function(fn, NULL, NULL, ret, 1, link, NULL);
	if (EG(exception)) {
		zend_clear_exception();
		zval_ptr_dtor(ret);
		ZVAL_UNDEF(ret);
	}
}

#ifdef EMBER_MYSQLND
/*
 * The server a mysqli link reached, from its mysqlnd connection (mysqlnd's own choice: `localhost` is the unix socket,
 * the given one or /tmp/mysql.sock; otherwise TCP to the host at the port, 3306 when none). mysqlnd's reverse API is
 * looked up at run time, so the extension loads whether or not mysqlnd is.
 */
static size_t mysqli_server(zval *link, char *out)
{
	typedef MYSQLND *(*to_mysqlnd_fn)(zval *, const unsigned int, unsigned int *);
	to_mysqlnd_fn to_mysqlnd = (to_mysqlnd_fn) dlsym(RTLD_DEFAULT, "zval_to_mysqlnd");
	unsigned int saved = 0;
	size_t n = 0;
	if (!to_mysqlnd) {
		return 0;
	}
	MYSQLND *m = to_mysqlnd(link, 0, &saved);
	if (EG(exception)) {
		zend_clear_exception();
	}
	if (!m || !m->data) {
		return 0;
	}
	/* the lookup negotiated the client API capabilities: give the link back its own */
	MYSQLND_CONN_DATA *c = m->data;
	c->m->negotiate_client_api_capabilities(c, saved);
	if (c->unix_socket.s) {
		n = unix_server(out, c->unix_socket.s, c->unix_socket.l, NULL);
	} else if (c->hostname.s) {
		n = tcp_server(out, c->hostname.s, c->hostname.l, c->port ? c->port : 3306);
	}
	return n;
}
#endif

/* The server a pgsql link reached: `pg_host` (a socket directory starts with a slash), `pg_port` (5432 when none). */
static size_t pgsql_server(zval *link, char *out)
{
	zval host, port;
	size_t n = 0;
	call_on_link(ZEND_STRL("pg_host"), link, &host);
	call_on_link(ZEND_STRL("pg_port"), link, &port);
	if (Z_TYPE(host) == IS_STRING && Z_TYPE(port) == IS_STRING &&
		(!Z_STRLEN(port) || valid_port(Z_STRVAL(port), Z_STRLEN(port)))) {
		unsigned long p = Z_STRLEN(port) ? strtoul(Z_STRVAL(port), NULL, 10) : 5432;
		if (Z_STRLEN(host) && Z_STRVAL(host)[0] == '/') {
			char suffix[24];
			snprintf(suffix, sizeof suffix, "/.s.PGSQL.%lu", p);
			n = p ? unix_server(out, Z_STRVAL(host), Z_STRLEN(host), suffix) : 0;
		} else {
			n = tcp_server(out, Z_STRVAL(host), Z_STRLEN(host), p);
		}
	}
	zval_ptr_dtor(&host);
	zval_ptr_dtor(&port);
	return n;
}

/* ret is what the connect returned, or NULL when it threw. */
static void on_connect(int i, zend_execute_data *ex, zval *ret)
{
	if (!G(request)[0] || G(busy) || !ret || Z_TYPE_P(ret) == IS_FALSE || EG(exception)) {
		return;
	}
	int link_at = connects[i].link;
	zval *link = link_at == LINK_RETURNED ? ret : link_at == LINK_FIRST_ARG ? call_arg(ex, 0) : &ex->This;
	if (!link) {
		return;
	}
	ZVAL_DEREF(link);
	if (Z_TYPE_P(link) != IS_OBJECT) {
		return;
	}
	/* a plain copy: `This` carries call flags in its type info */
	zval obj, id;
	char server[SERVER_MAX + 1];
	size_t n = 0;
	ZVAL_OBJ(&obj, Z_OBJ_P(link));
	bool pgsql = connects[i].db == DB_PGSQL;
	G(busy) = true;
	if (pgsql) {
		call_on_link(ZEND_STRL("pg_get_pid"), &obj, &id);
	} else {
		call_on_link(ZEND_STRL("mysqli_thread_id"), &obj, &id);
	}
	if (Z_TYPE(id) == IS_LONG && Z_LVAL(id) > 0) {
		if (pgsql) {
			n = pgsql_server(&obj, server);
		} else {
#ifdef EMBER_MYSQLND
			n = mysqli_server(&obj, server);
#endif
		}
	}
	G(busy) = false;
	if (n) {
		submit_signal(SIGNAL_DATABASE_CONNECTION, (uint64_t) Z_LVAL(id), server, n);
	}
	zval_ptr_dtor(&id);
}

#if PHP_VERSION_ID >= 80200
/* PHP 8.2+ observes internal functions: begin handlers on the watched functions only. */
# define X(name) static void begin_##name(zend_execute_data *ex) { on_call(W_##name, ex); }
WATCHED(X)
# undef X

/* The entry of `connects` an internal function is, or -1. */
static int connect_of(zend_function *fn)
{
	zend_string *name = fn->common.function_name, *scope = fn->common.scope ? fn->common.scope->name : NULL;
	for (int i = 0; i < (int) CONNECTS; i++) {
		const char *s = connects[i].scope;
		if (!scope != !s || ZSTR_LEN(name) != strlen(connects[i].name) ||
			memcmp(ZSTR_VAL(name), connects[i].name, ZSTR_LEN(name))) {
			continue;
		}
		if (!s || !zend_binary_strcasecmp(ZSTR_VAL(scope), ZSTR_LEN(scope), s, strlen(s))) {
			return i;
		}
	}
	return -1;
}

# define CONNECT_END(i) static void end_connect_##i(zend_execute_data *ex, zval *ret) { on_connect(i, ex, ret); }
CONNECT_END(0) CONNECT_END(1) CONNECT_END(2) CONNECT_END(3) CONNECT_END(4) CONNECT_END(5) CONNECT_END(6)
# undef CONNECT_END

static const zend_observer_fcall_end_handler end_handlers[CONNECTS] = {
	end_connect_0, end_connect_1, end_connect_2, end_connect_3, end_connect_4, end_connect_5, end_connect_6,
};

static const zend_observer_fcall_begin_handler begin_handlers[] = {
# define X(name) begin_##name,
	WATCHED(X)
# undef X
};

static zend_observer_fcall_handlers observer_init(zend_execute_data *ex)
{
	zend_function *fn = ex->func;
	if (fn->type != ZEND_INTERNAL_FUNCTION || !fn->common.function_name) {
		return (zend_observer_fcall_handlers) {NULL, NULL};
	}
	if (!fn->common.scope) {
		for (int i = 0; i < W_COUNT; i++) {
			if (ZSTR_LEN(fn->common.function_name) == strlen(watched_names[i]) &&
				!memcmp(ZSTR_VAL(fn->common.function_name), watched_names[i], strlen(watched_names[i]))) {
				return (zend_observer_fcall_handlers) {begin_handlers[i],
					i == W_file_get_contents && G(read_provenance) ? end_read : NULL};
			}
		}
	}
	int c = connect_of(fn);
	return (zend_observer_fcall_handlers) {NULL, c < 0 ? NULL : end_handlers[c]};
}
#else
/* PHP 8.1 observes user functions only: the watched functions' handlers are wrapped instead. */
static zif_handler orig_handlers[W_COUNT];

# define X(name) \
	static ZEND_NAMED_FUNCTION(wrap_##name) \
	{ \
		on_call(W_##name, execute_data); \
		orig_handlers[W_##name](INTERNAL_FUNCTION_PARAM_PASSTHRU); \
		if (W_##name == W_file_get_contents && G(read_provenance)) { \
			end_read(execute_data, return_value); \
		} \
	}
WATCHED(X)
# undef X

static const zif_handler wrap_handlers[] = {
# define X(name) wrap_##name,
	WATCHED(X)
# undef X
};

/* and the database connects', which report once the original returned */
static zif_handler connect_orig[CONNECTS];

# define CONNECT_WRAP(i) \
	static ZEND_NAMED_FUNCTION(wrap_connect_##i) \
	{ \
		connect_orig[i](INTERNAL_FUNCTION_PARAM_PASSTHRU); \
		on_connect(i, execute_data, EG(exception) ? NULL : return_value); \
	}
CONNECT_WRAP(0) CONNECT_WRAP(1) CONNECT_WRAP(2) CONNECT_WRAP(3) CONNECT_WRAP(4) CONNECT_WRAP(5) CONNECT_WRAP(6)
# undef CONNECT_WRAP

static const zif_handler connect_wraps[CONNECTS] = {
	wrap_connect_0, wrap_connect_1, wrap_connect_2, wrap_connect_3, wrap_connect_4, wrap_connect_5, wrap_connect_6,
};

static void wrap(zend_function *fn, zif_handler *orig, zif_handler handler, bool on)
{
	if (!fn || fn->type != ZEND_INTERNAL_FUNCTION) {
		return;
	}
	if (on) {
		*orig = fn->internal_function.handler;
		fn->internal_function.handler = handler;
	} else if (*orig && fn->internal_function.handler == handler) {
		fn->internal_function.handler = *orig;
	}
}

static void wrap_functions(bool on)
{
	for (int i = 0; i < W_COUNT; i++) {
		wrap(zend_hash_str_find_ptr(CG(function_table), watched_names[i], strlen(watched_names[i])),
			&orig_handlers[i], wrap_handlers[i], on);
	}
	for (size_t i = 0; i < CONNECTS; i++) {
		HashTable *table = CG(function_table);
		if (connects[i].scope) {
			zend_class_entry *ce = zend_hash_str_find_ptr(CG(class_table), connects[i].scope, strlen(connects[i].scope));
			if (!ce) {
				continue;
			}
			table = &ce->function_table;
		}
		wrap(zend_hash_str_find_ptr(table, connects[i].name, strlen(connects[i].name)), &connect_orig[i],
			connect_wraps[i], on);
	}
}
#endif

/* OPcache is caching this SAPI's scripts, so a compile is a new or changed file. */
static bool opcache_on(void)
{
	return zend_ini_long(ZEND_STRL("opcache.enable"), 0) &&
		(G(http) || zend_ini_long(ZEND_STRL("opcache.enable_cli"), 0));
}

static zend_op_array *(*orig_compile_file)(zend_file_handle *fh, int type);

static zend_op_array *ember_compile_file(zend_file_handle *fh, int type)
{
	int64_t ts = now_ms();
	zend_op_array *op = orig_compile_file(fh, type);
	if (op && op->filename && G(watch) && !G(busy) && opcache_on()) {
		arg path = {"path", ZSTR_VAL(op->filename), ZSTR_LEN(op->filename)};
		G(busy) = true;
		submit_php("include", &path, 1, caller_file(EG(current_execute_data)), ts, false);
		G(busy) = false;
	}
	return op;
}

#if PHP_VERSION_ID >= 80200
static zend_op_array *(*orig_compile_string)(zend_string *source, const char *filename, zend_compile_position position);

static zend_op_array *ember_compile_string(zend_string *source, const char *filename, zend_compile_position position)
#else
static zend_op_array *(*orig_compile_string)(zend_string *source, const char *filename);

static zend_op_array *ember_compile_string(zend_string *source, const char *filename)
#endif
{
	if (G(watch) && !G(busy)) {
		arg code = {"code", ZSTR_VAL(source), ZSTR_LEN(source)};
		G(busy) = true;
		submit_php("eval", &code, 1, caller_file(EG(current_execute_data)), now_ms(), false);
		G(busy) = false;
	}
#if PHP_VERSION_ID >= 80200
	return orig_compile_string(source, filename, position);
#else
	return orig_compile_string(source, filename);
#endif
}

/* ---- output -------------------------------------------------------------------------------------------------- */

static size_t (*orig_ub_write)(const char *str, size_t len);
static int (*orig_send_headers)(sapi_headers_struct *headers);
static void (*orig_send_header)(sapi_header_struct *header, void *context);

/* Counts the bytes the script output as PHP hands them to the server; header lines (FastCGI SAPIs write them
 * through ub_write too) are not output. */
static size_t ember_ub_write(const char *str, size_t len)
{
	size_t n = orig_ub_write(str, len);
	if (!G(in_headers)) {
		G(out_bytes) += (zend_long) n;
	}
	return n;
}

static int ember_send_headers(sapi_headers_struct *headers)
{
	bool in = G(in_headers);
	G(in_headers) = true;
	int r = orig_send_headers(headers);
	G(in_headers) = in;
	return r;
}

static void ember_send_header(sapi_header_struct *header, void *context)
{
	bool in = G(in_headers);
	G(in_headers) = true;
	orig_send_header(header, context);
	G(in_headers) = in;
}

/* ---- functions ----------------------------------------------------------------------------------------------- */

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_ember_set_principal, 0, 1, IS_VOID, 0)
	ZEND_ARG_TYPE_INFO(0, principal, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_ember_set_actor, 0, 1, IS_VOID, 0)
	ZEND_ARG_TYPE_INFO(0, actor, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_ember_set_route, 0, 1, IS_VOID, 0)
	ZEND_ARG_TYPE_INFO(0, route, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_ember_stats, 0, 0, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_ember_trace_id, 0, 0, IS_STRING, 1)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_ember_export_traces, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, otlp, IS_STRING, 0)
ZEND_END_ARG_INFO()

/* Share the private Ember trace ID with trusted in-process instrumentation. */
PHP_FUNCTION(ember_trace_id)
{
	ZEND_PARSE_PARAMETERS_NONE();
	if (!G(request)[0]) {
		RETURN_NULL();
	}
	RETURN_STRINGL(G(request), 32);
}

/* Records the principal the script authenticated for this request; the last call wins. */
PHP_FUNCTION(ember_set_principal)
{
	zend_string *principal;
	ZEND_PARSE_PARAMETERS_START(1, 1)
		Z_PARAM_STR(principal)
	ZEND_PARSE_PARAMETERS_END();
	if (G(principal)) {
		zend_string_release(G(principal));
	}
	G(principal) = zend_string_copy(principal);
}

/* Records the actor of this request (a token claim, a service field) over what ember.actor read; last wins. */
PHP_FUNCTION(ember_set_actor)
{
	zend_string *actor;
	ZEND_PARSE_PARAMETERS_START(1, 1)
		Z_PARAM_STR(actor)
	ZEND_PARSE_PARAMETERS_END();
	if (G(actor)) {
		zend_string_release(G(actor));
	}
	G(actor) = zend_string_copy(actor);
}

/* Only a trusted router supplies this template. An explicit empty string reports no match. */
PHP_FUNCTION(ember_set_route)
{
	zend_string *route;
	ZEND_PARSE_PARAMETERS_START(1, 1)
		Z_PARAM_STR(route)
	ZEND_PARSE_PARAMETERS_END();
	if (!G(http) || ZSTR_LEN(route) > 128) {
		return;
	}
	if (ZSTR_LEN(route) && (ZSTR_VAL(route)[0] != '/' || strspn(ZSTR_VAL(route),
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./{}:*$[]-") != ZSTR_LEN(route))) {
		return;
	}
	zend_string *operation = ZSTR_LEN(route) ? http_operation(route) : ZSTR_EMPTY_ALLOC();
	if (G(route_operation)) {
		zend_string_release(G(route_operation));
	}
	G(route_operation) = operation;
}

/*
 * Sends an encoded ExportTraceServiceRequest as a Submission's `traces` through the same transport, for the PHP SDK:
 * no watched call, and the same size limit and drop counting as every submission. False when dropped, empty or
 * disabled.
 */
PHP_FUNCTION(ember_export_traces)
{
	zend_string *otlp;
	ew w;
	ZEND_PARSE_PARAMETERS_START(1, 1)
		Z_PARAM_STR(otlp)
	ZEND_PARSE_PARAMETERS_END();
	if (!G(enabled) || !ZSTR_LEN(otlp)) {
		RETURN_FALSE;
	}
	w_start(&w);
	w_bytes(&w, 4, ZSTR_VAL(otlp), ZSTR_LEN(otlp));
	RETURN_BOOL(submit(&w));
}

/* The submissions this process sent and dropped. */
PHP_FUNCTION(ember_stats)
{
	ZEND_PARSE_PARAMETERS_NONE();
	array_init(return_value);
	add_assoc_long(return_value, "sent", G(sent));
	add_assoc_long(return_value, "dropped", G(dropped));
	if (G(read_provenance)) {
		add_assoc_long(return_value, "read_untracked", G(read_untracked));
	}
}

static const zend_function_entry ember_functions[] = {
	PHP_FE(ember_set_principal, arginfo_ember_set_principal)
	PHP_FE(ember_set_actor, arginfo_ember_set_actor)
	PHP_FE(ember_set_route, arginfo_ember_set_route)
	PHP_FE(ember_stats, arginfo_ember_stats)
	PHP_FE(ember_trace_id, arginfo_ember_trace_id)
	PHP_FE(ember_export_traces, arginfo_ember_export_traces)
	PHP_FE_END
};

/* ---- module -------------------------------------------------------------------------------------------------- */

PHP_INI_BEGIN()
	STD_PHP_INI_BOOLEAN("ember.enabled", "1", PHP_INI_SYSTEM, OnUpdateBool, enabled, zend_ember_globals, ember_globals)
	STD_PHP_INI_ENTRY("ember.socket", "/run/ember/ember.sock", PHP_INI_SYSTEM, OnUpdateString, socket,
		zend_ember_globals, ember_globals)
	STD_PHP_INI_ENTRY("ember.key_file", "", PHP_INI_SYSTEM, OnUpdateString, key_file, zend_ember_globals, ember_globals)
	STD_PHP_INI_ENTRY("ember.node", "", PHP_INI_SYSTEM, OnUpdateString, node, zend_ember_globals, ember_globals)
	STD_PHP_INI_ENTRY("ember.native_library", "/opt/ember/libember_native.so", PHP_INI_SYSTEM, OnUpdateString,
		native_library, zend_ember_globals, ember_globals)
	STD_PHP_INI_ENTRY("ember.capture_limit", "65536", PHP_INI_SYSTEM, OnUpdateLong, capture_limit,
		zend_ember_globals, ember_globals)
	STD_PHP_INI_ENTRY("ember.trusted_proxies", "", PHP_INI_SYSTEM, OnUpdateTrustedProxies, trusted_proxies,
		zend_ember_globals, ember_globals)
	STD_PHP_INI_BOOLEAN("ember.cli", "0", PHP_INI_SYSTEM, OnUpdateBool, cli, zend_ember_globals, ember_globals)
	STD_PHP_INI_BOOLEAN("ember.read_provenance", "0", PHP_INI_SYSTEM, OnUpdateBool, read_provenance,
		zend_ember_globals, ember_globals)
	STD_PHP_INI_ENTRY("ember.actor", "", PHP_INI_SYSTEM, OnUpdateActor, actor_ini, zend_ember_globals, ember_globals)
PHP_INI_END()

static PHP_GINIT_FUNCTION(ember)
{
#if defined(COMPILE_DL_EMBER) && defined(ZTS)
	ZEND_TSRMLS_CACHE_UPDATE();
#endif
	memset(ember_globals, 0, sizeof *ember_globals);
	ember_globals->fd = -1;
	ZVAL_UNDEF(&ember_globals->server);
}

static PHP_GSHUTDOWN_FUNCTION(ember)
{
	native_close(&ember_globals->native);
	if (ember_globals->fd >= 0) {
		close(ember_globals->fd);
	}
	if (ember_globals->buf) {
		pefree(ember_globals->buf, 1);
	}
	if (ember_globals->nets) {
		pefree(ember_globals->nets, 1);
	}
}

static PHP_MINIT_FUNCTION(ember)
{
	REGISTER_INI_ENTRIES();
	G(standalone_startup) = standalone();
	if (G(standalone_startup) && G(enabled)) {
		native_load(&G(native));
	}
	if (G(read_provenance)) {
		read_handlers(true);
	}
	orig_ub_write = sapi_module.ub_write;
	sapi_module.ub_write = ember_ub_write;
	if (sapi_module.send_headers) {
		orig_send_headers = sapi_module.send_headers;
		sapi_module.send_headers = ember_send_headers;
	}
	if (sapi_module.send_header) {
		orig_send_header = sapi_module.send_header;
		sapi_module.send_header = ember_send_header;
	}
	orig_compile_file = zend_compile_file;
	zend_compile_file = ember_compile_file;
	orig_compile_string = zend_compile_string;
	zend_compile_string = ember_compile_string;
#if PHP_VERSION_ID >= 80200
	zend_observer_fcall_register(observer_init);
#else
	wrap_functions(true);
#endif
	return SUCCESS;
}

static PHP_MSHUTDOWN_FUNCTION(ember)
{
	if (sapi_module.ub_write == ember_ub_write) {
		sapi_module.ub_write = orig_ub_write;
	}
	if (sapi_module.send_headers == ember_send_headers) {
		sapi_module.send_headers = orig_send_headers;
	}
	if (sapi_module.send_header == ember_send_header) {
		sapi_module.send_header = orig_send_header;
	}
	if (zend_compile_file == ember_compile_file) {
		zend_compile_file = orig_compile_file;
	}
	if (zend_compile_string == ember_compile_string) {
		zend_compile_string = orig_compile_string;
	}
#if PHP_VERSION_ID < 80200
	wrap_functions(false);
#endif
	if (G(read_provenance)) {
		read_handlers(false);
	}
	UNREGISTER_INI_ENTRIES();
	return SUCCESS;
}

static PHP_RINIT_FUNCTION(ember)
{
#if defined(COMPILE_DL_EMBER) && defined(ZTS)
	ZEND_TSRMLS_CACHE_UPDATE();
#endif
	G(http) = G(watch) = G(busy) = G(sampled) = false;
	G(standalone) = G(standalone_startup) || standalone();
	G(native_ready) = native_matches(&G(native));
	G(request)[0] = 0;
	G(operation) = G(route_operation) = G(principal) = G(actor) = NULL;
	G(out_bytes) = 0;
	G(in_headers) = false;
	G(trace_id)[0] = G(client)[0] = 0;
	ZVAL_UNDEF(&G(server));
	if (!G(enabled)) {
		return SUCCESS;
	}
	if (is_http_request()) {
		/* $_SERVER as the server passed it: scripts may rewrite theirs (WordPress adds slashes) */
		zend_is_auto_global_str(ZEND_STRL("_SERVER"));
		zval *server = &PG(http_globals)[TRACK_VARS_SERVER];
		if (Z_TYPE_P(server) != IS_ARRAY) {
			return SUCCESS;
		}
		ZVAL_COPY(&G(server), server);
		G(start_ms) = (int64_t) (sapi_get_request_time() * 1000.0);
		client_address();
		read_actor();
		trace_parent();
		G(http) = G(watch) = true;
		start_request();
	} else if (G(cli)) {
		const char *script = SG(request_info).path_translated;
		G(operation) = script && *script ? zend_strpprintf(0, "CLI %s", script) : zend_string_init("CLI", 3, 0);
		G(watch) = true;
		start_request();
	}
	return SUCCESS;
}

static PHP_RSHUTDOWN_FUNCTION(ember)
{
	if (G(http)) {
		G(busy) = true;
		submit_http();
	}
	submit_signal(SIGNAL_REQUEST_END, 0, NULL, 0);
	G(request)[0] = 0;
	G(http) = G(watch) = false;
	G(busy) = false;
	if (G(read).path) {
		zend_string_release(G(read).path);
	}
	memset(&G(read), 0, sizeof G(read));
	zval_ptr_dtor(&G(server));
	ZVAL_UNDEF(&G(server));
	if (G(operation)) {
		zend_string_release(G(operation));
		G(operation) = NULL;
	}
	if (G(route_operation)) {
		zend_string_release(G(route_operation));
		G(route_operation) = NULL;
	}
	if (G(principal)) {
		zend_string_release(G(principal));
		G(principal) = NULL;
	}
	if (G(actor)) {
		zend_string_release(G(actor));
		G(actor) = NULL;
	}
	return SUCCESS;
}

static PHP_MINFO_FUNCTION(ember)
{
	char n[32];
	php_info_print_table_start();
	php_info_print_table_row(2, "Ember sensor", G(enabled) ? "enabled" : "disabled");
	php_info_print_table_row(2, "version", PHP_EMBER_VERSION);
	snprintf(n, sizeof n, ZEND_LONG_FMT, G(sent));
	php_info_print_table_row(2, "submissions sent", n);
	snprintf(n, sizeof n, ZEND_LONG_FMT, G(dropped));
	php_info_print_table_row(2, "submissions dropped", n);
	php_info_print_table_end();
	DISPLAY_INI_ENTRIES();
}

static const zend_module_dep ember_deps[] = {
	ZEND_MOD_OPTIONAL("curl")
	ZEND_MOD_OPTIONAL("pcntl")
	ZEND_MOD_OPTIONAL("mysqli")
	ZEND_MOD_OPTIONAL("pgsql")
	ZEND_MOD_END
};

zend_module_entry ember_module_entry = {
	STANDARD_MODULE_HEADER_EX,
	NULL,
	ember_deps,
	"ember",
	ember_functions,
	PHP_MINIT(ember),
	PHP_MSHUTDOWN(ember),
	PHP_RINIT(ember),
	PHP_RSHUTDOWN(ember),
	PHP_MINFO(ember),
	PHP_EMBER_VERSION,
	PHP_MODULE_GLOBALS(ember),
	PHP_GINIT(ember),
	PHP_GSHUTDOWN(ember),
	NULL,
	STANDARD_MODULE_PROPERTIES_EX
};

#ifdef COMPILE_DL_EMBER
# ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
# endif
ZEND_GET_MODULE(ember)
#endif
