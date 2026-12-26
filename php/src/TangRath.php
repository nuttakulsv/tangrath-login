<?php

declare(strict_types=1);

namespace Nuttakulsv\TangRath;

/** Log in with Tang Rath (DGA Digital ID). */
final class TangRath
{
    public const PRODUCTION = 'https://connect.egov.go.th';
    public const UAT = 'https://connect.dga.or.th';
    public const DEFAULT_SCOPES = ['openid', 'citizen_id', 'citizen_id_verified', 'given_name', 'family_name', 'ial_level'];
    private const SKEW_SECONDS = 60;

    private readonly string $issuer;

    /**
     * @param string $clientId the Consumer-Key from DGA
     * @param string $clientSecret the ConsumerSecret, exactly as DGA sent it; it is converted for you
     * @param string $redirectUri must match the URI registered with DGA character for character
     * @param list<string> $scopes "openid" is always added
     * @param string $issuer PRODUCTION, UAT, or the address of the mock server
     * @param float $minIal people can open an account without proving who they are. Anyone below this level is refused,
     *     and so is a citizen ID that is not marked as verified. 0 lets everyone in
     * @param bool $rawSecret true only if DGA tells you to send the secret without converting it
     */
    public function __construct(
        private readonly string $clientId,
        #[\SensitiveParameter] private readonly string $clientSecret,
        private readonly string $redirectUri,
        private readonly array $scopes = self::DEFAULT_SCOPES,
        string $issuer = self::PRODUCTION,
        private readonly float $minIal = 1.3,
        private readonly bool $rawSecret = false,
    ) {
        if ($clientId === '' || $clientSecret === '' || $redirectUri === '') {
            throw new \InvalidArgumentException('clientId, clientSecret and redirectUri are required');
        }
        $this->issuer = rtrim($issuer, '/');
        if (parse_url($this->issuer, PHP_URL_SCHEME) !== 'https' && !in_array(parse_url($this->issuer, PHP_URL_HOST), ['localhost', '127.0.0.1'], true)) {
            throw new \InvalidArgumentException('issuer must use https');
        }
    }

    /**
     * Redirect the visitor to "url" and keep "session" in $_SESSION until the callback.
     *
     * @return array{url: string, session: array{state: string, nonce: string, verifier: string}}
     */
    public function login(): array
    {
        $session = ['state' => self::random(), 'nonce' => self::random(), 'verifier' => self::random()];
        $q = [
            'response_type' => 'code',
            'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUri,
            'scope' => implode(' ', array_unique(['openid', ...$this->scopes])),
            'state' => $session['state'],
            'nonce' => $session['nonce'],
            'code_challenge' => self::base64Url(hash('sha256', $session['verifier'], true)),
            'code_challenge_method' => 'S256',
        ];
        return ['url' => "$this->issuer/connect/authorize?" . http_build_query($q), 'session' => $session];
    }

    /**
     * @param array<string, mixed> $query $_GET
     * @param array<string, string>|null $session what login() gave you
     * @return array{user: User, idToken: string, accessToken: string}
     */
    public function callback(array $query, ?array $session): array
    {
        $get = static fn (string $k): string => is_string($query[$k] ?? null) ? $query[$k] : '';
        if (empty($session['state']) || empty($session['nonce']) || empty($session['verifier']) || !hash_equals($session['state'], $get('state'))) {
            throw new TangRathException('state', 'login session is missing or does not match this callback');
        }
        if ($get('error') !== '') {
            throw new TangRathException('denied', $get('error_description') ?: $get('error'));
        }
        if ($get('code') === '') {
            throw new TangRathException('state', 'callback has no code');
        }

        $t = $this->json('/connect/token', form: [
            'grant_type' => 'authorization_code',
            'code' => $get('code'),
            'redirect_uri' => $this->redirectUri,
            'code_verifier' => $session['verifier'],
            'client_id' => $this->clientId,
            'client_secret' => $this->rawSecret ? $this->clientSecret : self::encodeSecret($this->clientSecret),
        ]);
        if (!is_string($t['access_token'] ?? null)) {
            throw new TangRathException('http', 'DGA returned no access token');
        }
        if (!is_string($t['id_token'] ?? null)) {
            throw new TangRathException('token', 'DGA did not return an ID token');
        }
        $signed = $this->verify($t['id_token'], $session['nonce']);

        // The ID token says who logged in. The personal data is at the userinfo endpoint.
        $info = $this->json('/connect/userinfo', bearer: $t['access_token']);
        if (($info['sub'] ?? null) !== $signed['sub']) {
            throw new TangRathException('token', 'userinfo is about someone else');
        }
        $user = new User([...$info, ...$signed]); // what is signed wins
        if ($this->minIal > 0) {
            if ($user->ial < $this->minIal) {
                throw new TangRathException('ial', 'identity assurance level is ' . ($user->ial ?: 'missing') . ", at least $this->minIal is needed");
            }
            if ($user->citizenId !== '' && !$user->citizenIdVerified) {
                throw new TangRathException('ial', 'citizen ID is not marked as verified (is the citizen_id_verified scope there?)');
            }
        }
        return ['user' => $user, 'idToken' => $t['id_token'], 'accessToken' => $t['access_token']];
    }

    /**
     * Redirect here after you have ended your own session. Without this the next person on the same computer can get in
     * without scanning. $returnTo must be registered with DGA.
     */
    public function logoutUrl(string $idToken, ?string $returnTo = null): string
    {
        return "$this->issuer/connect/endsession?" . http_build_query(array_filter(['id_token_hint' => $idToken, 'post_logout_redirect_uri' => $returnTo]));
    }

    /**
     * DGA's own samples run the secret through MD5 with the salt "EGA" seven times before they send it.
     * It is their format, not a way to protect anything. Use this when you log in with another OpenID Connect library.
     */
    public static function encodeSecret(#[\SensitiveParameter] string $secret): string
    {
        $s = trim($secret);
        for ($i = 0; $i < 7; $i++) {
            $s = md5($s . 'EGA');
        }
        return $s;
    }

    /** 1234567890123 becomes x-xxxx-xxxxx-12-3, for logs and screens. */
    public static function maskCitizenId(string $id): string
    {
        return preg_match('/^\d{13}$/D', $id) ? 'x-xxxx-xxxxx-' . substr($id, 10, 2) . '-' . $id[12] : 'x-xxxx-xxxxx-xx-x';
    }

    /** @return array<string, mixed> */
    private function verify(string $idToken, string $nonce): array
    {
        $parts = explode('.', $idToken);
        $header = json_decode(self::fromBase64Url($parts[0]), true);
        $c = json_decode(self::fromBase64Url($parts[1] ?? ''), true);
        if (count($parts) !== 3 || !is_array($header) || !is_array($c)) {
            throw new TangRathException('token', 'malformed ID token');
        }
        if (($header['alg'] ?? null) !== 'RS256') {
            throw new TangRathException('token', 'ID token is not signed with RS256');
        }
        if (openssl_verify("$parts[0].$parts[1]", self::fromBase64Url($parts[2]), $this->key($header['kid'] ?? null), OPENSSL_ALGO_SHA256) !== 1) {
            throw new TangRathException('token', 'ID token signature is not valid');
        }
        $number = static fn (string $k): bool => is_int($c[$k] ?? null) || is_float($c[$k] ?? null);
        $aud = (array) ($c['aud'] ?? []);
        $problem = match (true) {
            ($c['iss'] ?? null) !== $this->issuer => 'issuer',
            $aud === [] || array_filter($aud, fn ($a) => $a !== $this->clientId) !== [] => 'audience',
            !$number('exp') || $c['exp'] < time() - self::SKEW_SECONDS => 'expiry',
            !$number('iat') || $c['iat'] > time() + self::SKEW_SECONDS => 'issue time',
            ($c['nonce'] ?? null) !== $nonce => 'nonce',
            !is_string($c['sub'] ?? null) || $c['sub'] === '' => 'subject',
            default => null,
        };
        if ($problem !== null) {
            throw new TangRathException('token', "ID token has a wrong $problem");
        }
        return $c;
    }

    /** Fetched for every login, because PHP forgets everything between requests. */
    private function key(mixed $kid): \OpenSSLAsymmetricKey
    {
        $keys = $this->json('/.well-known/openid-configuration/jwks')['keys'] ?? null;
        foreach (is_array($keys) ? $keys : [] as $k) {
            if (!is_array($k) || ($k['kty'] ?? null) !== 'RSA' || !is_string($kid) || ($k['kid'] ?? null) !== $kid) {
                continue;
            }
            $der = static function (int $tag, string $body): string {
                $n = strlen($body);
                $size = $n < 128 ? '' : ltrim(pack('N', $n), "\0");
                return chr($tag) . ($n < 128 ? chr($n) : chr(0x80 | strlen($size)) . $size) . $body;
            };
            $int = static fn (mixed $v): string => $der(0x02, "\0" . self::fromBase64Url(is_string($v) ? $v : '')); // the zero keeps it positive
            $rsa = $der(0x30, $int($k['n'] ?? null) . $int($k['e'] ?? null));
            $spki = $der(0x30, hex2bin('300d06092a864886f70d0101010500') . $der(0x03, "\0$rsa"));
            $key = openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . '-----END PUBLIC KEY-----');
            if ($key === false || openssl_pkey_get_details($key)['bits'] < 2048) {
                throw new TangRathException('http', 'DGA returned a signing key that cannot be used');
            }
            return $key;
        }
        throw new TangRathException('token', 'ID token is signed with an unknown key');
    }

    /**
     * @param array<string, string>|null $form
     * @return array<string, mixed>
     */
    private function json(string $path, ?array $form = null, ?string $bearer = null): array
    {
        $ch = curl_init($this->issuer . $path);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER => $bearer === null ? [] : ["Authorization: Bearer $bearer"],
        ] + ($form === null ? [] : [CURLOPT_POSTFIELDS => http_build_query($form)]));
        // Certificates are checked, which is curl's default. Fix your CA bundle instead of turning that off.
        $body = curl_exec($ch);
        if (!is_string($body)) {
            throw new TangRathException('http', 'could not reach DGA: ' . curl_error($ch));
        }
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($status !== 200) {
            throw new TangRathException('http', "DGA answered $status: " . substr($body, 0, 300));
        }
        $v = json_decode($body, true);
        if (!is_array($v)) {
            throw new TangRathException('http', 'DGA did not answer with a JSON object');
        }
        return $v;
    }

    private static function random(): string
    {
        return self::base64Url(random_bytes(32));
    }

    private static function base64Url(string $b): string
    {
        return rtrim(strtr(base64_encode($b), '+/', '-_'), '=');
    }

    private static function fromBase64Url(string $s): string
    {
        return (string) base64_decode(strtr($s, '-_', '+/'));
    }
}
