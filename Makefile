.DEFAULT_GOAL := test
RUNTIME_ASSETS := libember_native-linux-amd64.so ember-proto.tar.gz ember-conformance-linux-amd64.tar.gz
include runtime.mk

PHP ?= php
COMPOSER ?= composer
RECEIVER := $(RUNTIME_DIR)/bin/ember-receiver
PROTO := $(RUNTIME_DIR)/proto
# PHP 8.2-8.4 need phpseclib for the worker's key wrapping.
PURE_AUTOLOAD ?= $(CURDIR)/data/pure/vendor/autoload.php
# The worker and its namespace need PHP 8.2; the rest of the SDK runs from 7.4.
PURE := $(shell $(PHP) -r 'echo (int) (PHP_VERSION_ID >= 80200);')

.PHONY: package lint test test-sdk test-native test-pure

# The library for native delivery that a release attaches (README.md, "Native standalone delivery").
package: runtime
	mkdir -p data/dist
	cp "$(RUNTIME_DIR)/libember_native-linux-amd64.so" data/dist/

lint:
	$(COMPOSER) validate --strict --no-check-publish
	@set -e; for file in $$(find *.php bin src tests -type f $(if $(filter 0,$(PURE)),-not -path 'src/Pure/*' -not -name 'pure*' \
	  -not -name queue.php -not -name http-vectors.php -not -name clock-server.php)); do $(PHP) -l "$$file" >/dev/null; done

test: test-sdk test-native $(if $(filter 1,$(PURE)),test-pure)

test-sdk: runtime
	$(COMPOSER) dump-autoload --no-plugins --no-scripts --quiet
	$(PHP) tests/scopes.php
	$(PHP) tests/spans.php
	$(PHP) tests/operations.php
	$(PHP) tests/fingerprint.php
	$(PHP) tests/connections.php
	$(PHP) tests/access.php

# Redaction through the native library. Needs FFI.
test-native: runtime
	$(PHP) -d ffi.enable=1 tests/native.php "$(RUNTIME_DIR)/libember_native-linux-amd64.so"

# The queue, the worker and the producer, against the platform's vectors and a local signed receiver. No FFI.
test-pure: runtime $(PURE_AUTOLOAD)
	$(PHP) tests/http-vectors.php "$(PROTO)" "$(PURE_AUTOLOAD)"
	$(PHP) tests/pure-attributes.php "$(PROTO)"
	$(PHP) -d zend.exception_ignore_args=1 tests/pure-redaction.php "$(PROTO)" "$(PURE_AUTOLOAD)"
	$(PHP) tests/pure-access.php "$(PROTO)" "$(PURE_AUTOLOAD)"
	$(PHP) tests/pure-scrub.php
	$(PHP) tests/queue.php "$(PURE_AUTOLOAD)"
	PURE_AUTOLOAD="$(PURE_AUTOLOAD)" $(PHP) -d zend.exception_ignore_args=1 tests/pure-platform.php "$(PROTO)"
	$(PHP) -d zend.exception_ignore_args=1 -d memory_limit=128M tests/pure.php "$(RECEIVER)" "$(PURE_AUTOLOAD)"
	$(PHP) -d ffi.enable=1 -d zend.exception_ignore_args=1 tests/pure-native.php "$(RUNTIME_DIR)/libember_native-linux-amd64.so" "$(PURE_AUTOLOAD)"

$(CURDIR)/data/pure/vendor/autoload.php:
	mkdir -p data/pure
	$(COMPOSER) --working-dir=data/pure require --quiet --no-interaction --no-plugins --no-scripts 'phpseclib/phpseclib:^3.0.49'
