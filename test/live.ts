// Checks that the public parts of DGA's servers still look the way this library expects. No credentials needed.
import assert from 'node:assert/strict';
import { DEFAULT_SCOPES, PRODUCTION, UAT } from '../src/index.ts';

const wait = () => ({ signal: AbortSignal.timeout(20_000) });
const get = async (url: string) => {
  const res = await fetch(url, wait());
  assert.equal(res.status, 200, url);
  return (await res.json()) as Record<string, any>;
};

await Promise.all([PRODUCTION, UAT].map(async (issuer) => {
  const d = await get(`${issuer}/.well-known/openid-configuration`);
  assert.equal(d.issuer, issuer);
  for (const [name, path] of [['authorization', 'authorize'], ['token', 'token'], ['userinfo', 'userinfo'], ['end_session', 'endsession']]) {
    assert.equal(d[`${name}_endpoint`], `${issuer}/connect/${path}`);
  }
  assert.equal(d.jwks_uri, `${issuer}/.well-known/openid-configuration/jwks`);
  assert.deepEqual(d.id_token_signing_alg_values_supported, ['RS256']);
  assert.ok(d.token_endpoint_auth_methods_supported.includes('client_secret_post'));
  assert.ok(d.code_challenge_methods_supported.includes('S256'));
  for (const s of DEFAULT_SCOPES) assert.ok(d.scopes_supported.includes(s), s);
  const { keys } = await get(d.jwks_uri);
  assert.ok(keys.length > 0 && keys.every((k: JsonWebKey) => k.kty === 'RSA'));
  const refused = await fetch(`${issuer}/connect/token`, { method: 'POST', body: new URLSearchParams({ grant_type: 'authorization_code', code: 'x', client_id: 'x', client_secret: 'x' }), ...wait() });
  assert.deepEqual(await refused.json(), { error: 'invalid_client' });
  console.log(`ok ${issuer} (${keys.length} keys)`);
}));
