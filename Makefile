.DEFAULT_GOAL := build
RUNTIME_ASSETS := libember_native-linux-amd64.so ember-proto.tar.gz ember-conformance-linux-amd64.tar.gz \
                  libedge_core-linux-amd64.so edge_core.wasm
include runtime.mk

RECEIVER := $(RUNTIME_DIR)/bin/ember-receiver
PROTO := $(RUNTIME_DIR)/proto

# An official php image, or one based on it: the PHP the extension is built against.
PHP_IMAGE ?= php:8.3-apache
# Every PHP the extension supports, for test-all.
PHP_IMAGES := php:8.1-apache php:8.2-apache php:8.3-apache php:8.4-apache
OUT ?= $(CURDIR)/data/php/$(subst :,-,$(subst /,-,$(PHP_IMAGE)))
TEST_TAG := ember-php-test:$(subst :,-,$(subst /,-,$(PHP_IMAGE)))

.PHONY: build lint test-image test test-all test-pure smoke bench-wasm bench-php

# ember.so for PHP_IMAGE, the SDK (sdk/) and the shared standalone producer, into OUT.
PHP_BUILD := docker build -q --platform linux/amd64 --build-context "native=$(RUNTIME_DIR)" --build-arg PHP_IMAGE="$(PHP_IMAGE)"
build: runtime
	$(PHP_BUILD) --target so --output "type=local,dest=$(OUT)" .

# Compile the extension with the local phpize and php-config (devenv provides them), without Docker, with -Werror,
# in a scratch copy of ext/ so its sources stay clean. Catches compile errors fast; test is the real check.
lint:
	tmp=$$(mktemp -d) && cp ext/* $$tmp && cd $$tmp && phpize >/dev/null && ./configure -q >/dev/null && \
	  make -s EXTRA_CFLAGS="-Wall -Wextra -Wno-unused-parameter -Werror"; status=$$?; rm -rf $$tmp; exit $$status

test-image: runtime
	$(PHP_BUILD) --target test -t "$(TEST_TAG)" \
	  --build-arg EXTRA_CFLAGS="-Wall -Wextra -Wno-unused-parameter -Werror" . >/dev/null

# In PHP_IMAGE (tests/run.sh): php-http.json (extension and SDK), php.json (extension), the SDK's spans (decoded with
# the vendored OTLP protos), the failure modes and the database connection signals against MariaDB and PostgreSQL in
# the image, received by `ember listen`. Also exercises the packaged standalone producer. Compiles with -Werror.
test: test-image
	docker run --platform linux/amd64 --rm -v "$(RUNTIME_DIR)/bin/ember":/usr/local/bin/ember:ro -v "$(PROTO)":/proto:ro \
	  -v "$(RECEIVER)":/usr/local/bin/ember-receiver:ro \
	  -v "$(CURDIR)/tests":/usr/src/ember/tests:ro "$(TEST_TAG)" sh /usr/src/ember/tests/run.sh

.PHONY: test-sdk release
test-sdk:
	composer validate --strict
	composer dump-autoload --no-plugins --no-scripts
	php tests/scopes.php

test-all: test-sdk test-pure
	for image in $(PHP_IMAGES); do $(MAKE) test PHP_IMAGE=$$image || exit 1; done

# Build from an explicit file list so a local release cannot include unrelated output.
release: runtime
	mkdir -p data/release
	cp runtime.version runtime.sha256 data/release/
	tar -czf data/release/ember-php-sdk.tar.gz autoload.php bootstrap.php composer.json functions.php \
	  README.md SENSOR.md runtime.version runtime.sha256 bin/ember-php src/*.php src/OpenTelemetry/*.php src/Pure/*.php
	@set -e; for image in $(PHP_IMAGES); do \
	  name=$$(echo "$$image" | tr '/:' '--'); \
	  $(MAKE) build PHP_IMAGE="$$image" OUT="$(CURDIR)/data/php/$$name"; \
	  tar -czf "data/release/ember-$$name-linux-amd64.tar.gz" -C "data/php/$$name" ember.so libember_native.so; \
	done
	cd data/release && sha256sum *.tar.gz runtime.version runtime.sha256 > SHA256SUMS

# Exercise the shipped sender without FFI against the signed integration receiver. On PHP <8.5
# PURE_AUTOLOAD must point to a Composer autoloader providing phpseclib 3.
PURE_AUTOLOAD ?=
test-pure: runtime
	PURE_AUTOLOAD="$(PURE_AUTOLOAD)" $(BENCH_PHP) -d ffi.enable=false -d zend.exception_ignore_args=1 tests/pure-platform.php "$(PROTO)"
	$(BENCH_PHP) -d ffi.enable=false -d zend.exception_ignore_args=1 -d memory_limit=128M tests/pure.php \
	  "$(RECEIVER)" $(if $(PURE_AUTOLOAD),"$(PURE_AUTOLOAD)")

# Differential checks and timings. Only the Rust reference loads FFI.
BENCH_PHP ?= php
BENCH_NATIVE_FLAGS ?= -d ffi.enable=true
bench-php: BENCH_DIR := $(CURDIR)/data/php-pure
bench-php: BENCH_MODES ?= parity php native
bench-php: BENCH_MEMORY ?= 128M
bench-wasm: BENCH_DIR := $(CURDIR)/data/php-wasm
bench-wasm: BENCH_MODES ?= native compiled interpreter
bench-wasm: BENCH_MEMORY ?= 1536M
bench-php bench-wasm: runtime
	mkdir -p "$(BENCH_DIR)/proto"
	composer --working-dir="$(BENCH_DIR)" require --no-interaction --no-plugins --no-scripts \
	  google/protobuf:5.37.1 $(if $(filter compiled interpreter,$(BENCH_MODES)),wasm-php/wasm-php:0.2.5)
	protoc -I "$(PROTO)" --php_out="$(BENCH_DIR)/proto" "$(PROTO)"/ember/v1/*.proto \
	  "$(PROTO)"/opentelemetry/proto/*/v1/*.proto "$(PROTO)"/opentelemetry/proto/collector/trace/v1/*.proto
	@set -e; tmp=$$(mktemp -d "$(BENCH_DIR)/run.XXXXXX"); trap 'rm -rf "$$tmp"' EXIT; \
	  for mode in $(BENCH_MODES); do \
	    flags="-d ffi.enable=false"; \
	    case "$$mode" in native|parity) flags="$(BENCH_NATIVE_FLAGS)";; esac; \
	    run() { $(BENCH_PHP) -d memory_limit=$(BENCH_MEMORY) -d zend.exception_ignore_args=1 $$flags tests/wasm.php \
	      "$$1" "$(BENCH_DIR)" "$$tmp" "$(RUNTIME_DIR)" "$@"; }; \
	    if [ "$$mode" = compiled ]; then run compile; fi; \
	    run "$$mode"; \
	  done

# Post-response prototype: real FPM, APCu, TLS and the signed Rust receiver. No external service.
# BENCH_FPM and BENCH_PHP must match. Set BENCH_APCU to apcu.so if not already loaded.
.PHONY: bench-direct
BENCH_FPM ?= php-fpm
bench-direct: runtime
	python3 tests/direct/bench.py "$(RECEIVER)" "$(BENCH_PHP)" "$(BENCH_FPM)" "$(BENCH_APCU)" "$(PURE_AUTOLOAD)"

# Optional smoke against an isolated platform, with the caller's read-only service connection key.
SMOKE_NETWORK ?= host
smoke: test-image
	@test -f "$(EMBER_KEY_FILE)" && test -n "$(EMBER_NODE)" || { echo "set EMBER_KEY_FILE and EMBER_NODE"; exit 1; }
	docker run --platform linux/amd64 --rm --network "$(SMOKE_NETWORK)" --user "$$(id -u):$$(id -g)" \
	  --mount "type=bind,src=$(abspath $(EMBER_KEY_FILE)),dst=/run/ember.key,readonly" \
	  -e EMBER_KEY_FILE=/run/ember.key -e EMBER_NODE \
	  -v "$(CURDIR)/tests":/usr/src/ember/tests:ro "$(TEST_TAG)" timeout 30 php -n /usr/src/ember/tests/smoke.php
