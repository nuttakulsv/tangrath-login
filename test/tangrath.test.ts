import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import type { Server } from 'node:http';
import { encodeSecret, maskCitizenId, TangRath, TangRathError, UAT, type Options } from '../src/index.ts';
import { BAD_CLIENTS, startMock } from '../src/mock.ts';

let issuer = '';
let server: Server;
before(async () => ({ url: issuer, server } = await startMock(0)));
after(() => server.close());

const make = (o: Partial<Options> = {}) => new TangRath({ clientId: 'demo', clientSecret: 'demo', redirectUri: 'http://localhost:3000/callback', issuer, ...o });
const visit = async (url: string, person: string) => (await fetch(`${url}&mock_person=${person}`, { redirect: 'manual' })).headers.get('location') ?? '';
const code = (c: TangRathError['code'], text = /./) => (e: unknown) => e instanceof TangRathError && e.code === c && text.test(e.message);

test('the secret matches what the official PHP sample sends', () => {
  assert.equal(encodeSecret('demo'), '399e80a07bd12a4020a68c710f02ef55');
  assert.equal(encodeSecret(' G7kI60eI2Vr\n'), '147b050283319c41ea68d6c6dbd7b003');
});

test('login', async () => {
  for (const clientId of ['demo', 'text-values']) {
    const tr = make({ clientId });
    const { url, session } = tr.login();
    const back = await visit(url, '0');
    const { user, tokens } = await tr.callback(back, session);
    const { claims, ...rest } = user;
    assert.deepEqual(rest, {
      sub: 'mock-0', citizenId: '0000000000019', citizenIdVerified: true, givenName: 'สมชาย', familyName: 'ทดสอบ', name: 'สมชาย ทดสอบ',
      email: '', emailVerified: false, phoneNumber: '', phoneNumberVerified: false, ial: 2.3,
    });
    assert.equal(claims.sub, 'mock-0');
    await assert.rejects(tr.callback(back, session), code('http', /invalid_grant/), 'a code works once');

    const out = await fetch(tr.logoutUrl(tokens.idToken, 'http://localhost:3000/'), { redirect: 'manual' });
    assert.equal(out.headers.get('location'), 'http://localhost:3000/');
  }
  const { url, session } = make().login();
  await assert.rejects(make().callback(await visit(url, '0'), { ...session, verifier: 'guess' }), code('http', /invalid_grant/));
});

test('people who have not proved who they are', async () => {
  const enter = async (person: string, o: Partial<Options> = {}) => {
    const tr = make(o);
    const { url, session } = tr.login();
    return (await tr.callback(await visit(url, person), session)).user;
  };
  assert.equal((await enter('1')).ial, 1.3);
  await assert.rejects(enter('1', { minIal: 2.3 }), code('ial', /1\.3/));
  await assert.rejects(enter('2'), code('ial', /1\.1/));
  await assert.rejects(enter('0', { scopes: ['citizen_id'] }), code('ial', /missing/));
  await assert.rejects(enter('0', { scopes: ['citizen_id', 'ial_level'] }), code('ial', /verified/));
  const anyone = await enter('2', { minIal: 0 });
  assert.deepEqual([anyone.citizenId, anyone.citizenIdVerified], ['0000000000035', false]);
});

test('callbacks that are not ours', async () => {
  const tr = make();
  const [mine, theirs] = [tr.login(), tr.login()];
  await assert.rejects(tr.callback(await visit(theirs.url, '0'), mine.session), code('state'));
  await assert.rejects(tr.callback(await visit(mine.url, '0'), undefined), code('state'));
  await assert.rejects(tr.callback('/callback?code=x&state=', { state: '', nonce: '', verifier: '' }), code('state'));
  await assert.rejects(tr.callback(await visit(mine.url, 'deny'), mine.session), code('denied'));
});

const reason: Record<string, RegExp> = {
  'bad-signature': /signature/, 'bad-alg': /RS256/, 'bad-kid': /unknown key/, 'bad-issuer': /issuer/, 'bad-audience': /audience/, 'extra-audience': /audience/,
  'bad-nonce': /nonce/, 'no-nonce': /nonce/, expired: /expiry/, future: /issue time/, 'no-id-token': /did not return/, 'other-userinfo': /someone else/, 'not-json': /JSON/,
};
for (const clientId of BAD_CLIENTS) {
  test(`refuses: ${clientId}`, async () => {
    const tr = make({ clientId });
    const { url, session } = tr.login();
    await assert.rejects(tr.callback(await visit(url, '0'), session), code(clientId === 'not-json' ? 'http' : 'token', reason[clientId]));
  });
}

test('server errors, options and helpers', async () => {
  for (const o of [{ clientSecret: 'wrong' }, { rawSecret: true }]) {
    const { url, session } = make(o).login();
    await assert.rejects(make(o).callback(await visit(url, '0'), session), (e) => code('http', /invalid_client/)(e) && (e as TangRathError).status === 400);
  }
  const { session } = make().login();
  await assert.rejects(make({ issuer: 'http://localhost:1' }).callback(`/callback?code=x&state=${session.state}`, session), code('http', /reach/));
  assert.throws(() => make({ clientSecret: '' }), /clientSecret/);
  assert.throws(() => make({ issuer: 'http://example.com' }), /https/);
  assert.throws(() => make({ minIal: NaN }), /minIal/);
  assert.equal(maskCitizenId('0000000000019'), 'x-xxxx-xxxxx-01-9');
  assert.equal(maskCitizenId('12'), 'x-xxxx-xxxxx-xx-x');
  const url = new URL(make({ issuer: UAT, scopes: ['openid', 'citizen_id'] }).login().url);
  assert.equal(url.origin + url.pathname, 'https://connect.dga.or.th/connect/authorize');
  assert.equal(url.searchParams.get('scope'), 'openid citizen_id');
});

test('the QR code of the mock: scan, consent, and back to the site', async () => {
  const { server: short, url: shortBase } = await startMock(0, { qrSeconds: 0 });
  after(() => short.close());
  const idOf = (html: string) => /mock\/app\?id=(\w+)/.exec(html)![1]!;
  const status = async (b: string, id: string) => ((await (await fetch(`${b}/mock/status?id=${id}`)).json()) as { status: string }).status;
  for (const [body, ok] of [['person=1', true], ['person=0&person=deny', false]] as const) {
    const { url, session } = make().login();
    const id = idOf(await (await fetch(url)).text());
    assert.equal(await status(issuer, id), 'waiting');
    assert.equal((await fetch(`${issuer}/mock/done?id=${id}`, { redirect: 'manual' })).status, 404, 'nobody has agreed yet');
    assert.match(await (await fetch(`${issuer}/mock/app?id=${id}`)).text(), /เลขประจำตัวประชาชน/);
    const answer = () => fetch(`${issuer}/mock/app?id=${id}`, { method: 'POST', body: new URLSearchParams(body) });
    assert.equal((await answer()).status, 200);
    assert.equal((await answer()).status, 410, 'one QR code, one answer');
    const back = (await fetch(`${issuer}/mock/done?id=${id}`, { redirect: 'manual' })).headers.get('location')!;
    if (ok) assert.equal((await make().callback(back, session)).user.name, 'สมหญิง ตัวอย่าง');
    else await assert.rejects(make().callback(back, session), { code: 'denied' });
  }
  const id = idOf(await (await fetch(make({ issuer: shortBase }).login().url)).text());
  assert.equal(await status(shortBase, id), 'expired');
});
