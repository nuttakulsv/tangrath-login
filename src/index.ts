import { createHash } from 'node:crypto';

export const PRODUCTION = 'https://connect.egov.go.th';
export const UAT = 'https://connect.dga.or.th';

export type Scope =
  | 'openid' | 'profile' | 'user_id' | 'citizen_id' | 'citizen_id_verified' | 'ial_level'
  | 'given_name' | 'middle_name' | 'family_name' | 'name' | 'birthdate'
  | 'email' | 'email_verified' | 'phone_number' | 'phone_number_verified' | 'preferred_username'
  | (string & {});

export const DEFAULT_SCOPES: Scope[] = ['openid', 'citizen_id', 'citizen_id_verified', 'given_name', 'family_name', 'ial_level'];

export interface Options {
  /** The Consumer-Key from DGA. */
  clientId: string;
  /** The ConsumerSecret, exactly as DGA sent it. It is converted for you, see `rawSecret`. */
  clientSecret: string;
  /** Must match the URI registered with DGA character for character. */
  redirectUri: string;
  /** DEFAULT_SCOPES if you leave it out. `openid` is always added. */
  scopes?: Scope[];
  /** PRODUCTION (default), UAT, or the address of the mock server. */
  issuer?: string;
  /**
   * People can open an account without proving who they are. Anyone below this level is refused, and so is a citizen ID
   * that is not marked as verified. 1.3 (default) = ID card with laser code, 2.3 = in person. 0 lets everyone in.
   */
  minIal?: number;
  /** Set to true only if DGA tells you to send the secret without converting it. */
  rawSecret?: boolean;
  timeoutMs?: number;
}

/** Keep this in the visitor's session between login() and callback(). */
export interface LoginSession {
  state: string;
  nonce: string;
  verifier: string;
}

export interface Tokens {
  accessToken: string;
  /** Needed for logoutUrl(). */
  idToken: string;
  refreshToken?: string;
}

/** Text you have no scope for is empty. */
export interface User {
  /** The account's ID at DGA. */
  sub: string;
  citizenId: string;
  citizenIdVerified: boolean;
  givenName: string;
  familyName: string;
  name: string;
  email: string;
  emailVerified: boolean;
  phoneNumber: string;
  phoneNumberVerified: boolean;
  /** Identity assurance level, such as 1.3 or 2.3. 0 when DGA did not say. */
  ial: number;
  /** Everything, as DGA sent it. */
  claims: Record<string, unknown>;
}

export type ErrorCode =
  | 'denied' // user cancelled, or DGA refused the request
  | 'state' // callback does not belong to this login
  | 'token' // ID token failed verification
  | 'ial' // the person has not proved who they are well enough, see minIal
  | 'http'; // DGA answered with an error, or did not answer

export class TangRathError extends Error {
  readonly code: ErrorCode;
  /** HTTP status from DGA, when there was one. */
  readonly status?: number;
  constructor(code: ErrorCode, message: string, status?: number, cause?: unknown) {
    super(message, { cause });
    this.name = 'TangRathError';
    this.code = code;
    this.status = status;
  }
}

type Json = Record<string, unknown>;
const SKEW_SECONDS = 60;
const KEY_LIFETIME_MS = 3_600_000; // so that a key DGA withdraws stops being trusted
const KEY_RETRY_MS = 60_000; // and unknown key IDs cannot make us hammer DGA

export class TangRath {
  readonly #o: Options;
  readonly #issuer: string;
  readonly #minIal: number;
  readonly #scopes: string[];
  #keys = new Map<string, JsonWebKey>();
  #keysFetched = 0;

  constructor(options: Options) {
    for (const k of ['clientId', 'clientSecret', 'redirectUri'] as const) {
      if (!options[k]) throw new TypeError(`TangRath: ${k} is required`);
    }
    this.#o = options;
    this.#issuer = (options.issuer || PRODUCTION).replace(/\/$/, '');
    this.#minIal = options.minIal ?? 1.3;
    if (!(this.#minIal >= 0)) throw new TypeError('TangRath: minIal must be a number');
    this.#scopes = [...new Set(['openid', ...(options.scopes ?? DEFAULT_SCOPES)])];
    const { protocol, hostname } = new URL(this.#issuer);
    if (protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(hostname)) {
      throw new TypeError('TangRath: issuer must use https');
    }
  }

  /** Redirect the visitor to `url` and keep `session` until the callback. */
  login(): { url: string; session: LoginSession } {
    const session: LoginSession = { state: random(), nonce: random(), verifier: random() };
    const q = new URLSearchParams({
      response_type: 'code',
      client_id: this.#o.clientId,
      redirect_uri: this.#o.redirectUri,
      scope: this.#scopes.join(' '),
      state: session.state,
      nonce: session.nonce,
      code_challenge: createHash('sha256').update(session.verifier).digest('base64url'),
      code_challenge_method: 'S256',
    });
    return { url: `${this.#issuer}/connect/authorize?${q}`, session };
  }

  /** Pass the callback URL (`/callback?code=...`) or its URLSearchParams, and the session from login(). */
  async callback(url: string | URL | URLSearchParams, session: LoginSession | null | undefined): Promise<{ user: User; tokens: Tokens }> {
    const q = url instanceof URLSearchParams ? url : new URL(url, this.#o.redirectUri).searchParams;
    if (!session?.state || !session.nonce || !session.verifier || q.get('state') !== session.state) {
      throw new TangRathError('state', 'login session is missing or does not match this callback');
    }
    const error = q.get('error');
    if (error) throw new TangRathError('denied', q.get('error_description') ?? error);
    const code = q.get('code');
    if (!code) throw new TangRathError('state', 'callback has no code');

    const t = await this.#json('/connect/token', {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: this.#o.redirectUri,
        code_verifier: session.verifier,
        client_id: this.#o.clientId,
        client_secret: this.#o.rawSecret ? this.#o.clientSecret : encodeSecret(this.#o.clientSecret),
      }),
    });
    if (typeof t.access_token !== 'string') throw new TangRathError('http', 'DGA returned no access token');
    if (typeof t.id_token !== 'string') throw new TangRathError('token', 'DGA did not return an ID token');
    const signed = await this.#verify(t.id_token, session.nonce);

    // The ID token says who logged in. The personal data is at the userinfo endpoint.
    const info = await this.#json('/connect/userinfo', { headers: { authorization: `Bearer ${t.access_token}` } });
    if (info.sub !== signed.sub) throw new TangRathError('token', 'userinfo is about someone else');
    const user = userFrom({ ...info, ...signed }); // what is signed wins
    if (this.#minIal > 0) {
      if (user.ial < this.#minIal) throw new TangRathError('ial', `identity assurance level is ${user.ial || 'missing'}, at least ${this.#minIal} is needed`);
      if (user.citizenId && !user.citizenIdVerified) throw new TangRathError('ial', 'citizen ID is not marked as verified (is the citizen_id_verified scope there?)');
    }
    return { user, tokens: { accessToken: t.access_token, idToken: t.id_token, refreshToken: t.refresh_token as string | undefined } };
  }

  /**
   * Redirect here after you have ended your own session. Without this the next person on the same computer can get in
   * without scanning. `returnTo` must be registered with DGA.
   */
  logoutUrl(idToken: string, returnTo?: string): string {
    const q = new URLSearchParams({ id_token_hint: idToken, ...(returnTo ? { post_logout_redirect_uri: returnTo } : {}) });
    return `${this.#issuer}/connect/endsession?${q}`;
  }

  async #verify(idToken: string, nonce: string): Promise<Json> {
    const parts = idToken.split('.');
    const [head = '', body = '', sig = ''] = parts;
    let header: Json, claims: Json;
    try {
      if (parts.length !== 3) throw new Error('expected three parts');
      [header, claims] = [head, body].map((p) => JSON.parse(Buffer.from(p, 'base64url').toString()) as Json) as [Json, Json];
    } catch (e) {
      throw new TangRathError('token', 'malformed ID token', undefined, e);
    }
    if (header.alg !== 'RS256') throw new TangRathError('token', 'ID token is not signed with RS256');

    const key = await this.#key(String(header.kid ?? ''));
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, Buffer.from(sig, 'base64url'), new TextEncoder().encode(`${head}.${body}`));
    if (!ok) throw new TangRathError('token', 'ID token signature is not valid');

    const now = Date.now() / 1000;
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const problem =
      claims.iss !== this.#issuer ? 'issuer'
      : !aud.length || aud.some((a) => a !== this.#o.clientId) ? 'audience'
      : typeof claims.exp !== 'number' || claims.exp < now - SKEW_SECONDS ? 'expiry'
      : typeof claims.iat !== 'number' || claims.iat > now + SKEW_SECONDS ? 'issue time'
      : claims.nonce !== nonce ? 'nonce'
      : typeof claims.sub !== 'string' || !claims.sub ? 'subject'
      : null;
    if (problem) throw new TangRathError('token', `ID token has a wrong ${problem}`);
    return claims;
  }

  async #key(kid: string): Promise<CryptoKey> {
    const age = Date.now() - this.#keysFetched;
    if (age > KEY_LIFETIME_MS || (!this.#keys.has(kid) && age > KEY_RETRY_MS)) {
      const { keys } = await this.#json('/.well-known/openid-configuration/jwks');
      if (!Array.isArray(keys)) throw new TangRathError('http', 'DGA returned no signing keys');
      this.#keys = new Map(keys.map((k: JsonWebKey & { kid?: string }) => [String(k.kid), k]));
      this.#keysFetched = Date.now();
    }
    const jwk = this.#keys.get(kid);
    if (!jwk) throw new TangRathError('token', 'ID token is signed with an unknown key');
    return crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  }

  async #json(path: string, init: RequestInit = {}): Promise<Json> {
    let res: Response, text: string;
    try {
      res = await fetch(this.#issuer + path, { ...init, redirect: 'error', signal: AbortSignal.timeout(this.#o.timeoutMs ?? 15_000) });
      text = await res.text();
    } catch (e) {
      throw new TangRathError('http', 'could not reach DGA', undefined, e);
    }
    if (!res.ok) throw new TangRathError('http', `DGA answered ${res.status}: ${text.slice(0, 300)}`, res.status);
    try {
      const v: unknown = JSON.parse(text);
      if (typeof v === 'object' && v !== null) return v as Json;
    } catch { /* same answer below */ }
    throw new TangRathError('http', 'DGA did not answer with a JSON object');
  }
}

/**
 * DGA's own PHP and .NET samples run the secret through MD5 with the salt "EGA" seven times before they send it.
 * It is their format, not a way to protect anything. Use this when you log in with another OpenID Connect library.
 */
export function encodeSecret(secret: string): string {
  let s = secret.trim();
  for (let i = 0; i < 7; i++) s = createHash('md5').update(`${s}EGA`).digest('hex');
  return s;
}

/** 1234567890123 becomes x-xxxx-xxxxx-12-3, for logs and screens. */
export function maskCitizenId(id: string): string {
  return /^\d{13}$/.test(id) ? `x-xxxx-xxxxx-${id.slice(10, 12)}-${id[12]}` : 'x-xxxx-xxxxx-xx-x';
}

function userFrom(c: Json): User {
  const text = (k: string) => (typeof c[k] === 'string' || typeof c[k] === 'number' ? String(c[k]) : '');
  const yes = (k: string) => c[k] === true || text(k).toLowerCase() === 'true'; // sent as text by some versions
  const [givenName, familyName] = [text('given_name'), text('family_name')];
  return {
    sub: text('sub'),
    citizenId: text('citizen_id'),
    citizenIdVerified: yes('citizen_id_verified'),
    givenName,
    familyName,
    name: text('name') || [givenName, familyName].filter(Boolean).join(' '),
    email: text('email'),
    emailVerified: yes('email_verified'),
    phoneNumber: text('phone_number'),
    phoneNumberVerified: yes('phone_number_verified'),
    ial: Number(text('ial_level')) || 0,
    claims: c,
  };
}

const random = () => Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
