# Builds ember.so against the PHP of PHP_IMAGE (an official php image, or one based on it). `--target so --output DIR`
# writes ember.so, sdk/ and libember_native.so from the `native` build context (see Makefile); the `test`
# stage, which `make test` tests, is that with mysqli and pgsql, MariaDB and PostgreSQL servers for them, and the OTLP
# decoder of tests/otlp.py.
ARG PHP_IMAGE=php:8.3-apache

FROM ${PHP_IMAGE} AS php
RUN set -eux; \
    if command -v apk >/dev/null; then apk add --no-cache $PHPIZE_DEPS; \
    else apt-get update; apt-get install -y --no-install-recommends $PHPIZE_DEPS; rm -rf /var/lib/apt/lists/*; fi

FROM php AS build
COPY ext/config.m4 ext/php_ember.h ext/ember.c /usr/src/ember/
ARG EXTRA_CFLAGS="-Wall -Wextra -Wno-unused-parameter"
RUN set -eux; cd /usr/src/ember; phpize; ./configure; make -j"$(nproc)" EXTRA_CFLAGS="$EXTRA_CFLAGS"; make install
COPY autoload.php bootstrap.php composer.json functions.php README.md SENSOR.md /usr/src/ember/sdk/
COPY src/ /usr/src/ember/sdk/src/
COPY bin/ember-php /usr/src/ember/sdk/bin/

FROM scratch AS so
COPY --from=build /usr/src/ember/modules/ember.so /
COPY --from=build /usr/src/ember/sdk/ /sdk/
COPY --from=native libember_native-linux-amd64.so /libember_native.so

FROM php AS test
RUN set -eux; apt-get update; \
    apt-get install -y --no-install-recommends protobuf-compiler python3-protobuf libpq-dev mariadb-server \
      mariadb-client postgresql libffi-dev; \
    rm -rf /var/lib/apt/lists/*; \
    php -m | grep -iqx ffi || docker-php-ext-install ffi; \
    php -m | grep -qx pcntl || docker-php-ext-install pcntl; \
    php -m | grep -qx mysqli || docker-php-ext-install mysqli; \
    php -m | grep -qx pgsql || docker-php-ext-install pgsql
COPY --from=so / /opt/ember/
RUN cp /opt/ember/ember.so "$(php-config --extension-dir)/"
