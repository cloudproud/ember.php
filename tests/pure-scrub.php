<?php
// Secret names, secrets inside a value whose own name says nothing, and statements in attributes: the cases of
// detect::text, detect::scrub and detect::redact. hunter2 and S are secrets.
declare(strict_types=1);

use Ember\Otlp;
use Ember\Pure\Redaction;
use Ember\Pure\Scrub;

require __DIR__ . '/support.php';

foreach (['password', 'user_pass', 'X-Api-Key', 'awsCredentials', 'private_key', 'privateKey', 'AccessKeyId', 'X-Amz-Signature',
    'id_jwt', '_csrf', 'X-XSRF', 'cvv2', 'X-Auth-Key', 'otp', 'otpCode', 'OTP', 'sms-otp', 'cvc', 'sig', 'body.otp1'] as $name) {
    check(Otlp::secret($name), "$name is secret");
}
foreach (['value', 'color', 'author', 'auth_method', 'key', 'sort_key', 'option', 'opinion', 'pinned', 'description', 'footprint',
    'hotplug', 'design', 'signal', 'signed_at', 'assignee', 'id', '', 'é', 'primary_key'] as $name) {
    check(!Otlp::secret($name), "$name is not secret");
}

foreach ([
    ['https://a.test/cb?code=1&access_token=S&x=2', 'https://a.test/cb?code=1&access_token=[redacted]&x=2'],
    ['/cb?X-Amz-Signature=S#top', '/cb?X-Amz-Signature=[redacted]'],
    ['next=https%3A%2F%2Fa.test%2F%3Ftoken%3DS%26x%3D1', 'next=https%3A%2F%2Fa.test%2F%3Ftoken%3D[redacted]%26x%3D1'],
    ['api%5Fkey=S', 'api%5Fkey=[redacted]'],
    ['postgres://app:S@db:5432/shop?sslmode=require', 'postgres://app:[redacted]@db:5432/shop?sslmode=require'],
    ['https://S@git.test/a.git', 'https://[redacted]@git.test/a.git'],
    ['redis://:S@cache', 'redis://:[redacted]@cache'],
    ['a://u:p@S@h b://u:S@h', 'a://u:[redacted]@h b://u:[redacted]@h'],
    ["host=h password = 'S \\' S' dbname=shop", "host=h password = '[redacted]' dbname=shop"],
    ['Server=h;Password=S;Database=shop', 'Server=h;Password=[redacted];Database=shop'],
    ['cache:6379,password=S,ssl=True', 'cache:6379,password=[redacted]'],
    ['login failed: token=S, user=7', 'login failed: token=[redacted], user=7'],
    ['token=\\"S\\"', 'token=\\"[redacted]'],
    ['{"password":"S","color":"blue"}', '{"password":"[redacted]","color":"blue"}'],
    ['[{"credential":{"value":"S"}},{"value":"blue"}]', '[{"credential":{"value":"[redacted]"}},{"value":"blue"}]'],
    ['{"color":"blue","password":"S', '{"color":"blue","password":"[redacted]"'],
    ['{"dsn":"mysql://a:S@db/x"}', '{"dsn":"mysql://a:[redacted]@db/x"}'],
    ['[token=S]', '[token=[redacted]'], // no JSON
    ['[1e, token=S]', '[1e, token=[redacted]'],
] as [$text, $expected]) {
    check(Scrub::text($text) === $expected, "$text -> " . Scrub::text($text));
    check(Scrub::text($expected) === $expected, "Again: $text");
}
foreach (['', '=', '%3D', 'blue', 'a=b', 'https://a.test/?q=1&page=2', 'https://session.test/?q=token', 'ssh://git@h/a',
    'https%3A%2F%2Fsession.test%2F%3Fq%3D1', '[info] token refreshed', '[1, 2]', '{"value":"blue"}', 'mail ann@a.test', 'a://b',
    'token=', 'password reset', '1 = 1', 'footprint=3', 'é=é', 'design=x'] as $text) {
    check(Scrub::text($text) === $text, "$text -> " . Scrub::text($text));
}
foreach (['é https://ü:hünter2@h/é?token=hünter2&é=1', "password='hün\\é", 'x%3Ftoken%3Dhünter2%26a', 'token=\\',
    '{"a":"token=hünter2","password":"hünter2"}'] as $text) {
    for ($n = 0; $n <= mb_strlen($text); ++$n) {
        $out = Scrub::text(mb_substr($text, 0, $n));
        check(preg_match('//u', $out) === 1 && (!str_contains($out, 'hün')
            || (!str_contains($out, '@') && str_contains($out, 'ü:'))), "Cut at $n: $out");
    }
}

$statement = static function (string $sql, string $system = 'postgresql', string $rules = ''): string {
    $redaction = new Redaction($rules);
    $span = $redaction->span(Otlp::attributes(9, ['db.query.text' => $sql, 'db.system.name' => $system]));
    return fields(fields(fields($redaction->span($span, true))[9][0])[2][0])[1][0];
};
foreach (['postgresql' => [
    "UPDATE u SET password = crypt('hunter2', gen_salt('bf')) WHERE id = 7",
    "INSERT INTO u (name, password) VALUES ('ann', crypt('hunter2', 'x')), ('bob', upper(trim('hunter2'))) RETURNING id",
    'INSERT INTO a.u (name, password) VALUES ' . str_repeat("('ann', 'hunter2'), ", 40) . "('ann', 'hunter2')",
    "UPDATE u SET password = ('hunter2')", "UPDATE u SET password = 'a' || 'hunter2'", "SET app.jwt_token TO 'hunter2'",
    "SET LOCAL app.credential = 'hunter2'", "SELECT set_config('app.token', 'hunter2', false)",
    "SELECT jsonb_build_object('color', 'blue', 'token', 'hunter2')", "SELECT 1 FROM c WHERE config->>'password' = 'hunter2'",
    "INSERT INTO t (config) VALUES ('{\"password\":\"hunter2\",\"color\":\"blue\"}')",
    "SELECT 1 FROM t WHERE config @> '{\"token\":\"hunter2\"}'", "CREATE SUBSCRIPTION s CONNECTION 'host=h password=hunter2'",
    'DO $$ BEGIN EXECUTE \'ALTER ROLE a PASSWORD \'\'hunter2\'\'\'; END $$', 'SELECT 1 -- password=hunter2',
    'SELECT /* token=hunter2 */ 1', "SELECT 'postgres://app:hunter2@db/shop'", 'SELECT 1 /* cut token=hunter2',
    "SELECT 'cut password=hunter2", "DO 'ALTER ROLE a PASSWORD ''hunter2", "UPDATE u SET jwt = 'hunter2'",
    "ALTER ROLE a PASSWORD E'hunter2\\''", "SELECT 1 FROM u WHERE \"password\" IN (1, 'hunter2')",
    "SELECT 1 FROM u WHERE 'hunter2' = u.password", "SELECT 1 FROM u WHERE pwd NOT LIKE U&'hunter2'",
    "SELECT 1 FROM u WHERE otp BETWEEN 1 AND 'hunter2'",
], 'mysql' => [
    "SET PASSWORD = PASSWORD('hunter2')", "UPDATE u SET user_pass = MD5('hunter2')", "SET @password := 'hunter2'",
    "CREATE USER a@h IDENTIFIED WITH caching_sha2_password BY 'hunter2'", "SET PASSWORD FOR 'a'@'h' = 'hunter2'",
    "CREATE USER a IDENTIFIED VIA ed25519 USING PASSWORD('hunter2')", "ALTER USER a IDENTIFIED WITH 'p' AS 'hunter2'",
    "SET PASSWORD FOR a = PASSWORD('hunter2')", "CREATE USER a IDENTIFIED VIA ed25519 USING 'hunter2'",
    "CREATE USER a IDENTIFIED BY 'hunter2'", 'SELECT 1 # password=hunter2', "SELECT 'it\\'s password=hunter2'",
    "SELECT JSON_SET(doc, '$.password', 'hunter2')", 'UPDATE u SET `password` = "hunter2"', "UPDATE u SET password = _utf8 'hunter2'",
    "/*!50000 SET PASSWORD = 'hunter2' */", "REPLACE LOW_PRIORITY INTO u (token) VALUE ('hunter2')",
]] as $system => $statements) {
    foreach ($statements as $sql) {
        check(!str_contains($statement($sql, $system), 'hunter2'), "$system: $sql -> " . $statement($sql, $system));
    }
}
foreach (["SELECT * FROM t WHERE color = 'blue' AND value = 'blue' AND id = 7", "ALTER ROLE a VALID UNTIL '2030-01-01'",
    "INSERT INTO sessions VALUES ('1', 'blue')", "CREATE TABLE sessions (state text DEFAULT 'new')",
    "SELECT * FROM mails WHERE kind IN ('password_reset', 'signup')", "SELECT 1 -- by the 'nightly' job",
    "INSERT INTO t (password_hint, name) SELECT a, 'blue' FROM u", "SELECT 'don''t = panic'",
    "SELECT jsonb_build_object('kind', 'password', 'color', 'blue')", "SELECT 'unterminated", 'SELECT $1::text, a.5, .5e3, 0x1F',
    'é'] as $sql) {
    check($statement($sql) === $sql, "$sql -> " . $statement($sql));
}
foreach ([
    ["SELECT 'it\\'s password=S; a\\\\b'", 'mysql', '', "SELECT 'it''s password=[redacted]; a\\\\b'"],
    ["SELECT set_config('app.token', 'S', false), 'host=h password=S user=a'", 'postgresql', '',
        "SELECT set_config('app.token', '[redacted]', false), 'host=h password=[redacted] user=a'"],
    ["UPDATE u SET color = 'blue', password = 'S'", 'postgresql', '', "UPDATE u SET color = 'blue', password = '[redacted]'"],
    ["UPDATE u SET color = 'blue', password = 'S'", 'postgresql', '*password*', "UPDATE u SET color = 'blue', password = '[redacted]'"],
    ["UPDATE u SET email = 'a@b.c', n = 1", 'postgresql', 'span.db.query.text.email', "UPDATE u SET email = '[redacted]', n = 1"],
    ["DO $$ UPDATE u SET color = 'blue', id = 7 $$", 'postgresql', 'span.db.query.text.color',
        "DO ' UPDATE u SET color = ''[redacted]'', id = 7 '"],
    ["DO $$ SET password = 'S' $$", 'postgresql', '!span.db.query.text.$1', "DO $$ SET password = 'S' $$"],
    ["SET password = 'S'", 'postgresql', '!span.db.query.text.password', "SET password = 'S'"],
    ["SELECT 'token=S'", 'postgresql', '!span.db.query.text', "SELECT 'token=S'"],
    ['SELECT 1', 'postgresql', 'span.db.query.text', '[redacted]'],
    ['{"find":"u","token":"S"}', 'mongodb', '', '{"find":"u","token":"[redacted]"}'],
] as [$sql, $system, $rules, $expected]) {
    check($statement($sql, $system, $rules) === $expected, "$rules: $sql -> " . $statement($sql, $system, $rules));
}
// A rule that names a secret column redacts it, also in a nested statement.
foreach (['', '*password*', '*.color', 'span.db.query.text.password'] as $rules) {
    foreach (["UPDATE u SET password = 'hunter2'", "DO $$ BEGIN UPDATE u SET password = 'hunter2'; END $$",
        "EXECUTE 'ALTER ROLE a PASSWORD ''hunter2'''", "SELECT 'password=hunter2'",
        "DO $$ UPDATE u SET password = crypt('hunter2', x), token = 'hunter2' $$", "DO 'token=hunter2 ''x'''",
        "SELECT '[it''s token=hunter2]'", 'DO $$ UPDATE u SET a = 1 -- password=hunter2 $$',
        "SELECT '{\"note\":\"it''s\",\"password\":\"hunter2\"}'"] as $sql) {
        check(!str_contains($statement($sql, 'postgresql', $rules), 'hunter2'), "$rules: $sql -> " . $statement($sql, 'postgresql', $rules));
    }
}
$nested = "SELECT 'password=hunter2'";
for ($n = 0; $n < 400; ++$n) {
    $nested = "DO \$a$n\$ $nested \$a$n\$";
}
check(!str_contains($statement($nested), 'hunter2') && strlen($statement($nested)) <= 2 * strlen($nested), 'Nested statements');
foreach (["DO 'ALTER ROLE a PASSWORD ''hunter2'''", "SELECT 1 /* a */ -- b\n, \"x\", E'\\u00e9\\x41\\101', \$t\$é\$t\$"] as $sql) {
    for ($n = 0; $n <= mb_strlen($sql); ++$n) {
        foreach (['postgresql', 'mysql'] as $system) {
            $out = $statement(mb_substr($sql, 0, $n) . ' ', $system);
            check(!str_contains($out, 'hunt') && preg_match('//u', $out) === 1, "Cut at $n: $out");
        }
    }
}
echo 'Verified secret names, values and statements on PHP ', PHP_VERSION, "\n";
