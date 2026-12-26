<?php
// php php/test.php   (starts the same mock server as the other languages, so it needs Node 24)
declare(strict_types=1);

use Nuttakulsv\TangRath\{TangRath, TangRathException, User};

foreach (['TangRathException', 'User', 'TangRath'] as $f) {
    require __DIR__ . "/src/$f.php";
}
$mock = proc_open(['node', __DIR__ . '/../src/mock.ts', '0'], [1 => ['pipe', 'w'], 2 => STDERR], $pipes);
register_shutdown_function(fn () => proc_terminate($mock));
$issuer = trim(str_replace('Mock Tang Rath: ', '', (string) fgets($pipes[1])));
$count = 0;

function ok(bool $yes, string $what): void
{
    global $count;
    if (!$yes) {
        fwrite(STDERR, "FAILED: $what\n");
        exit(1);
    }
    $count++;
}
function refused(string $reason, string $text, callable $run): void
{
    try {
        $run();
    } catch (TangRathException $e) {
        ok($e->reason === $reason && str_contains($e->getMessage(), $text), "$reason/$text, got $e->reason: {$e->getMessage()}");
        return;
    }
    ok(false, "$reason/$text was let through");
}
$make = fn (...$o) => new TangRath(...['clientId' => 'demo', 'clientSecret' => 'demo', 'redirectUri' => 'http://localhost:3000/callback', 'issuer' => $issuer, ...$o]);
function visit(string $url, string $person): array
{
    $ch = curl_init("$url&mock_person=$person");
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_exec($ch);
    parse_str((string) parse_url(curl_getinfo($ch, CURLINFO_REDIRECT_URL), PHP_URL_QUERY), $q);
    return $q;
}
$enter = function (string $person, ...$o) use ($make): User {
    $l = $make(...$o)->login();
    return $make(...$o)->callback(visit($l['url'], $person), $l['session'])['user'];
};

ok(TangRath::encodeSecret('demo') === '399e80a07bd12a4020a68c710f02ef55', 'secret');
foreach (['demo', 'text-values'] as $id) {
    $u = $enter('0', clientId: $id);
    ok([$u->citizenId, $u->citizenIdVerified, $u->name, $u->ial, $u->sub, $u->email] === ['0000000000019', true, 'สมชาย ทดสอบ', 2.3, 'mock-0', ''], "login $id");
}
$l = $make()->login();
$back = visit($l['url'], '0');
refused('http', 'invalid_grant', fn () => $make()->callback(visit($l['url'], '0'), ['verifier' => 'guess'] + $l['session']));
$r = $make()->callback($back, $l['session']);
refused('http', 'invalid_grant', fn () => $make()->callback($back, $l['session']));
ok(str_starts_with($make()->logoutUrl($r['idToken'], 'http://localhost:3000/'), "$issuer/connect/endsession?id_token_hint=ey"), 'logout');

refused('ial', '1.1', fn () => $enter('2'));
refused('ial', '1.3', fn () => $enter('1', minIal: 2.3));
refused('ial', 'missing', fn () => $enter('0', scopes: ['citizen_id']));
refused('ial', 'verified', fn () => $enter('0', scopes: ['citizen_id', 'ial_level']));
ok(!$enter('2', minIal: 0)->citizenIdVerified, 'minIal 0');

$other = $make()->login()['session'];
foreach ([$other, null, [], ['state' => '', 'nonce' => '', 'verifier' => '']] as $s) {
    refused('state', 'session', fn () => $make()->callback($back, $s));
}
refused('state', 'session', fn () => $make()->callback(['state' => ['x']], $l['session']));
refused('denied', 'denied', fn () => $make()->callback(visit($l['url'], 'deny'), $l['session']));

foreach ([
    'bad-signature' => 'signature', 'bad-alg' => 'RS256', 'bad-kid' => 'unknown key', 'bad-issuer' => 'issuer', 'bad-audience' => 'audience', 'extra-audience' => 'audience',
    'bad-nonce' => 'nonce', 'no-nonce' => 'nonce', 'expired' => 'expiry', 'future' => 'issue time', 'no-id-token' => 'did not return', 'other-userinfo' => 'someone else',
] as $id => $why) {
    refused('token', $why, fn () => $enter('0', clientId: $id));
}
refused('http', 'JSON', fn () => $enter('0', clientId: 'not-json'));
refused('http', 'invalid_client', fn () => $enter('0', clientSecret: 'wrong'));
refused('http', 'invalid_client', fn () => $enter('0', rawSecret: true));
try {
    $make(issuer: 'http://example.com');
    ok(false, 'plain http issuer');
} catch (InvalidArgumentException) {
    ok(true, '');
}
ok(TangRath::maskCitizenId('0000000000019') === 'x-xxxx-xxxxx-01-9' && !str_contains(TangRath::maskCitizenId('12'), '2'), 'mask');
echo "ok, $count checks\n";
