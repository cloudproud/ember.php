#!/bin/sh
# Runs inside the Dockerfile's `test` stage (see ../Makefile, test) with the `ember` binary on PATH and the repository's
# proto/ in /proto (the vectors and the OTLP protos): Apache with mod_php in prefork with one worker, so consecutive
# requests share one PHP process.
set -eu

cat > /etc/apache2/conf-enabled/ember-test.conf <<'EOF'
ServerName localhost
Listen [::1]:80
<IfModule mpm_prefork_module>
    StartServers 1
    MinSpareServers 1
    MaxSpareServers 1
    MaxRequestWorkers 1
</IfModule>
<Directory /var/www/html>
    FallbackResource /index.php
    # pass Authorization to PHP, as a site that reads it does (its masking is a vector)
    CGIPassAuth On
</Directory>
EOF
mkdir -p /run/ember

cd "$(dirname "$0")"
status=0
php -n runner.php ext /proto/vectors/php-http.json /proto/vectors/php.json || status=1
php -n runner.php sdk /proto/vectors/php-http.json || status=1
php -n runner.php traces || status=1
php -n runner.php failures || status=1
php -n runner.php standalone || status=1
php -n runner.php actor || status=1
php -n runner.php databases || status=1
exit $status
