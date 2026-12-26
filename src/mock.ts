#!/usr/bin/env node
// A stand-in for the Tang Rath login (DGA Digital ID) on your own machine. It issues tokens signed with a throwaway key.
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { realpathSync } from 'node:fs';
import { networkInterfaces } from 'node:os';
import { fileURLToPath } from 'node:url';
import { encodeSecret } from './index.ts';
import { qrPath } from './qr.ts';

// Numbers starting with 0 are not issued to citizens. Check digits are correct.
export const PEOPLE = [
  person('0000000000019', 'สมชาย', 'ทดสอบ', '1990-01-15', 2.3, 'พิสูจน์ตัวตนต่อหน้าเจ้าหน้าที่'),
  person('0000000000027', 'สมหญิง', 'ตัวอย่าง', '1985-06-30', 1.3, 'ใช้บัตรประชาชนกับเลขหลังบัตร'),
  person('0000000000035', 'สมปอง', 'ยังไม่ยืนยัน', '2000-12-01', 1.1, 'ยังไม่พิสูจน์ตัวตน'),
];

/** Client IDs that make the mock misbehave, so you can check that your code refuses. */
export const BAD_CLIENTS = ['bad-signature', 'bad-alg', 'bad-kid', 'bad-issuer', 'bad-audience', 'extra-audience', 'bad-nonce', 'no-nonce', 'expired', 'future', 'no-id-token', 'other-userinfo', 'not-json'];
// The client ID "text-values" is not wrong: it gets "true" and "2.3" as text, which your code should accept.

/** Every client has this secret. Like at DGA, it only works after encodeSecret(). */
export const SECRET = 'demo';

function person(citizenId: string, given: string, family: string, birthdate: string, ial: number, how: string) {
  const known = ial >= 1.3;
  return {
    how,
    claims: {
      citizen_id: citizenId, citizen_id_verified: known, given_name: given, given_name_verified: known, family_name: family, family_name_verified: known,
      name: `${given} ${family}`, birthdate, ial_level: ial, user_id: `mock-${citizenId.slice(-2)}`, preferred_username: `mock${citizenId.slice(-2)}`,
      email: `mock${citizenId.slice(-2)}@example.com`, email_verified: known, phone_number: '0000000000', phone_number_verified: known,
    } as Record<string, unknown>,
  };
}

/** Someone is looking at the QR code. */
interface Waiting {
  q: URLSearchParams;
  ref: string;
  expires: number;
  choice?: string;
}

/** With `phone`, other devices on your network can open the page behind the QR code. */
export async function startMock(port = 9800, { phone = false, qrSeconds = 120 } = {}): Promise<{ url: string; server: Server }> {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const stranger = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  const kid = randomBytes(20).toString('hex').toUpperCase();
  const codes = new Map<string, { q: URLSearchParams; who: number }>();
  const grants = new Map<string, { q: URLSearchParams; who: number }>();
  const waiting = new Map<string, Waiting>();
  let url = '';
  let phoneUrl = '';

  const server = createServer((req, res) => {
    answer(req, res).catch(() => res.destroy()); // a broken request must not stop the mock
  });

  async function answer(req: IncomingMessage, res: ServerResponse) {
    const { pathname, searchParams: q } = new URL('/' + (req.url ?? '').replace(/^\/+/, ''), url);
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    const fail = (status: number, error: string, description: string) => json(status, { error, error_description: description });

    // Phones only need the page behind the QR code. The rest hands out tokens to anyone, so it stays on this machine.
    if (pathname !== '/mock/app' && !/^(::1|(::ffff:)?127\.)/.test(req.socket.remoteAddress ?? '')) return fail(403, 'forbidden', 'Only for this machine');

    if (pathname === '/.well-known/openid-configuration') {
      const at = (p: string) => `${url}/connect/${p}`;
      return json(200, {
        issuer: url, jwks_uri: `${url}/.well-known/openid-configuration/jwks`, authorization_endpoint: at('authorize'), token_endpoint: at('token'),
        userinfo_endpoint: at('userinfo'), end_session_endpoint: at('endsession'), response_types_supported: ['code'], subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'], grant_types_supported: ['authorization_code'], code_challenge_methods_supported: ['S256'],
        scopes_supported: ['openid', 'profile', ...Object.keys(PEOPLE[0]!.claims)], token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
      });
    }
    if (pathname === '/.well-known/openid-configuration/jwks') return json(200, { keys: [{ ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' }] });

    if (pathname === '/connect/authorize') {
      const back = q.get('redirect_uri') ?? '';
      if (q.get('response_type') !== 'code' || !q.get('client_id') || !URL.canParse(back)) return fail(400, 'invalid_request', 'response_type, client_id and redirect_uri are required');
      const choice = q.get('mock_person'); // a shortcut for tests
      if (choice !== null) return finish(res, q, choice);
      for (const [k, v] of waiting) if (v.expires < Date.now()) waiting.delete(k);
      const id = randomBytes(12).toString('hex');
      const w: Waiting = { q, ref: randomBytes(3).toString('hex').toUpperCase(), expires: Date.now() + qrSeconds * 1000 };
      waiting.set(id, w);
      return html(res, 200, qrPage(w, id, `${phoneUrl}/mock/app?id=${id}`, phone));
    }

    // The next three belong to the mock. In real life, this happens between its page and its app.
    if (pathname.startsWith('/mock/')) {
      const body = req.method === 'POST' ? await read(req) : ''; // first, because the time may run out while it arrives
      const id = q.get('id') ?? '';
      const found = waiting.get(id);
      const w = found && found.expires > Date.now() ? found : undefined;
      if (pathname === '/mock/status') return json(200, { status: !w ? 'expired' : w.choice === undefined ? 'waiting' : 'done' });
      if (pathname === '/mock/app' && req.method === 'POST') {
        const choice = new URLSearchParams(body).getAll('person').at(-1) ?? 'deny';
        if (!w || w.choice !== undefined) return html(res, 410, appMessage('QR นี้ใช้ไม่ได้แล้ว', 'กลับไปที่หน้า QR แล้วสร้างใหม่'));
        w.choice = choice;
        return html(res, 200, PEOPLE[Number(choice)] ? appMessage('ยืนยันแล้ว', 'กลับไปที่หน้าที่เปิด QR ไว้ได้เลย') : appMessage('ไม่ยินยอม', 'ไม่มีข้อมูลถูกส่งออกไป ปิดหน้านี้ได้เลย'));
      }
      if (pathname === '/mock/app') return w && w.choice === undefined ? html(res, 200, appPage(w, id)) : html(res, 410, appMessage('QR นี้ใช้ไม่ได้แล้ว', 'กลับไปที่หน้า QR แล้วสร้างใหม่'));
      if (pathname === '/mock/done' && w?.choice !== undefined) {
        waiting.delete(id);
        return finish(res, w.q, w.choice);
      }
      return fail(404, 'not_found', 'No such page');
    }

    if (pathname === '/connect/userinfo') {
      const g = grants.get((req.headers.authorization ?? '').replace(/^Bearer /, ''));
      if (!g) return fail(401, 'invalid_token', 'Invalid token');
      const all = claims(g);
      const client = g.q.get('client_id');
      if (client === 'text-values') return json(200, Object.fromEntries(Object.entries(all).map(([k, v]) => [k, String(v)])));
      return json(200, client === 'other-userinfo' ? { ...all, sub: 'someone-else' } : all);
    }

    if (pathname === '/connect/endsession') {
      const back = q.get('post_logout_redirect_uri') ?? '';
      if (q.has('id_token_hint') && URL.canParse(back)) return void res.writeHead(302, { location: back, 'cache-control': 'no-store' }).end();
      return html(res, 200, appMessage('ออกจากระบบแล้ว', 'ปิดหน้านี้ได้เลย'));
    }

    if (pathname !== '/connect/token' || req.method !== 'POST') return fail(404, 'not_found', 'No such page');

    const form = new URLSearchParams(await read(req));
    const basic = Buffer.from((req.headers.authorization ?? '').replace(/^Basic /, ''), 'base64').toString();
    const cut = basic.indexOf(':');
    const client = cut > 0 ? basic.slice(0, cut) : form.get('client_id');
    const secret = cut > 0 ? basic.slice(cut + 1) : form.get('client_secret');
    if (client && secret === SECRET) console.error('ตัวจำลอง: ได้ client secret ที่ยังไม่แปลง ให้ใช้ encodeSecret() ก่อนส่ง');
    if (!client || secret !== encodeSecret(SECRET)) return json(400, { error: 'invalid_client' }); // DGA says no more than this either

    const code = form.get('code') ?? '';
    let grant = codes.get(code);
    codes.delete(code); // one use only
    const challenge = grant?.q.get('code_challenge') ?? '';
    if (challenge && createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url') !== challenge) grant = undefined;
    if (grant && grant.q.get('redirect_uri') !== form.get('redirect_uri')) grant = undefined;
    if (!grant || grant.q.get('client_id') !== client) return json(400, { error: 'invalid_grant' });
    if (client === 'not-json') return res.end('<html>');

    const access = randomBytes(24).toString('hex');
    grants.set(access, grant);
    json(200, {
      access_token: access, token_type: 'Bearer', expires_in: 3600, scope: grant.q.get('scope'),
      ...(client === 'no-id-token' ? {} : { id_token: idToken(grant, client) }),
    });
  }

  /** Sends the browser back to the site that asked. */
  function finish(res: ServerResponse, q: URLSearchParams, choice: string) {
    const to = new URL(q.get('redirect_uri') ?? '');
    const who = Number(choice);
    if (PEOPLE[who]) {
      const code = randomBytes(16).toString('hex');
      codes.set(code, { q, who });
      to.searchParams.set('code', code);
    } else {
      to.searchParams.set('error', 'access_denied');
      to.searchParams.set('error_description', 'The user denied the request');
    }
    if (q.has('state')) to.searchParams.set('state', q.get('state') ?? '');
    res.writeHead(302, { location: to.href, 'cache-control': 'no-store' }).end();
  }

  function claims({ q, who }: { q: URLSearchParams; who: number }): Record<string, unknown> {
    const scopes = (q.get('scope') ?? '').split(' ');
    return { sub: `mock-${who}`, ...Object.fromEntries(Object.entries(PEOPLE[who]!.claims).filter(([k]) => scopes.includes(k))) };
  }

  function idToken(grant: { q: URLSearchParams; who: number }, client: string): string {
    const now = Math.floor(Date.now() / 1000);
    const nonce = client === 'bad-nonce' ? 'someone-else' : client === 'no-nonce' ? undefined : (grant.q.get('nonce') ?? undefined);
    const payload = {
      sub: `mock-${grant.who}`, // no personal data here, it is at the userinfo endpoint
      iss: client === 'bad-issuer' ? 'https://example.com' : url,
      aud: client === 'bad-audience' ? 'someone-else' : client === 'extra-audience' ? [client, 'someone-else'] : client,
      iat: client === 'expired' ? now - 7200 : client === 'future' ? now + 3600 : now,
      exp: client === 'expired' ? now - 3600 : now + 300,
      auth_time: now,
      nonce,
    };
    const header = { alg: client === 'bad-alg' ? 'none' : 'RS256', typ: 'JWT', kid: client === 'bad-kid' ? 'unknown' : kid };
    return jwt(header, payload, client === 'bad-signature' ? stranger : privateKey);
  }

  await new Promise<void>((resolve, reject) => server.once('error', reject).listen(port, phone ? '0.0.0.0' : '127.0.0.1', resolve));
  const address = server.address();
  const actual = typeof address === 'object' && address ? address.port : port;
  url = `http://localhost:${actual}`;
  const lan = Object.values(networkInterfaces()).flat().find((n) => n?.family === 'IPv4' && !n.internal)?.address;
  phoneUrl = phone && lan ? `http://${lan}:${actual}` : url;
  return { url, server };
}

function jwt(header: object, payload: object, key: KeyObject): string {
  const body = [header, payload].map((x) => Buffer.from(JSON.stringify(x)).toString('base64url')).join('.');
  return `${body}.${sign('sha256', Buffer.from(body), key).toString('base64url')}`;
}

const escape = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

async function read(req: IncomingMessage): Promise<string> {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 100_000) throw new Error('too much data');
  }
  return raw;
}

function html(res: ServerResponse, status: number, body: string) {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }).end(body);
}

/** What the scopes are called on the consent page. */
const LABELS: Record<string, string> = {
  profile: 'ข้อมูลบัญชี', citizen_id: 'เลขประจำตัวประชาชน', citizen_id_verified: 'ผลการยืนยันเลขประจำตัว', ial_level: 'ระดับการพิสูจน์ตัวตน (IAL)',
  given_name: 'ชื่อ', family_name: 'นามสกุล', name: 'ชื่อ-นามสกุล', birthdate: 'วันเกิด', email: 'อีเมล', phone_number: 'เบอร์โทรศัพท์',
};

// Every page says that it is a mock, in a place that cannot be missed. Please keep it that way.
const layout = (title: string, body: string) => `<!doctype html>
<html lang="th">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} (ตัวจำลอง)</title>
<style>
  body { margin: 0; font: 1.125rem/1.6 system-ui, sans-serif; color: #13241f; background: #eef5f2 }
  .mock { padding: .6rem 1rem; text-align: center; font-weight: 600; color: #2b2100; background: #ffd54a }
  main { box-sizing: border-box; width: min(25rem, 100% - 2rem); margin: 1.5rem auto; padding: 1.5rem; border-radius: .75rem }
  .qr { text-align: center; color: #fff; background: #14614f }
  .app { background: #fff }
  h1 { margin: 0 0 .25rem; font-size: 1.75rem; line-height: 1.35; text-wrap: balance }
  p { margin: 0 0 1rem }
  .time { font-size: 1.25rem; font-weight: 600; font-variant-numeric: tabular-nums }
  svg { display: block; width: 100%; height: auto; margin: 0 0 1rem; background: #fff }
  .expired svg { opacity: .12 }
  ul { margin: 0 0 1.25rem; padding-left: 1.25rem }
  fieldset { margin: 0 0 1.25rem; padding: 0; border: 0 }
  legend { padding: 0; font-weight: 600 }
  label { display: flex; align-items: center; gap: .75rem; min-height: 3rem; padding: .35rem 0; cursor: pointer }
  small { display: block; font-size: 1rem; line-height: 1.4; color: #4a5f58 }
  input { flex: none; width: 1.25rem; height: 1.25rem; margin: 0; accent-color: #14614f }
  .button { display: block; box-sizing: border-box; width: 100%; margin-top: .75rem; padding: .8rem 1rem; border: 2px solid #14614f; border-radius: .5rem; font: inherit; font-weight: 600; text-align: center; text-decoration: none; color: #fff; background: #14614f; cursor: pointer; touch-action: manipulation }
  .button:hover { background: #0d4538 }
  .qr .button, .plain { color: #0d4538; background: #fff }
  .qr .button:hover, .plain:hover { background: #e2f1ec }
  .button:focus-visible, input:focus-visible { outline: 3px solid #13241f; outline-offset: 3px }
  .qr .button:focus-visible { outline-color: #ffd54a }
  [hidden] { display: none }
</style>
<div class="mock">ตัวจำลองสำหรับนักพัฒนา ไม่ใช่ทางรัฐจริง</div>
${body}
</html>`;

function qrPage(w: Waiting, id: string, address: string, phone: boolean): string {
  return layout('สแกน QR เพื่อเข้าสู่ระบบ', `<main class="qr">
<h1>เข้าสู่ระบบ</h1>
<p id="hint">${phone ? 'สแกนด้วยกล้องมือถือที่ต่อ Wi-Fi เดียวกัน' : 'กดปุ่มใต้ QR เพื่อเปิดหน้าแอปจำลอง'}</p>
<p class="time" role="timer">หมดเวลาใน <span id="left"></span></p>
<svg viewBox="0 0 45 45" role="img" aria-label="QR สำหรับเปิดหน้าแอปจำลอง" shape-rendering="crispEdges"><path d="${qrPath(address)}"/></svg>
<p>หมายเลขอ้างอิง ${w.ref}</p>
<a class="button" id="open" href="/mock/app?id=${id}" target="_blank" rel="noopener">เปิดหน้าแอปในเครื่องนี้</a>
<button class="button" id="again" hidden>สร้าง QR ใหม่</button>
<p role="status" id="status"></p>
</main>
<script>
  const $ = (id) => document.getElementById(id);
  const end = Date.now() + ${Math.max(0, w.expires - Date.now())};
  $('again').onclick = () => location.reload();
  function tick() {
    const s = Math.max(0, Math.ceil((end - Date.now()) / 1000));
    $('left').textContent = String(Math.floor(s / 60)).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0');
  }
  async function check() {
    tick();
    let status = 'waiting';
    try {
      status = (await (await fetch('/mock/status?id=${id}')).json()).status;
    } catch {} // the mock was restarted, or is gone
    if (status === 'done') return location.replace('/mock/done?id=${id}');
    if (status === 'expired' || Date.now() > end) {
      document.querySelector('main').classList.add('expired');
      $('status').textContent = 'QR หมดเวลาแล้ว';
      $('open').hidden = true;
      $('again').hidden = false;
      return;
    }
    setTimeout(check, 1000);
  }
  check();
</script>`);
}

function appPage(w: Waiting, id: string): string {
  const scopes = (w.q.get('scope') ?? '').split(' ').filter((s) => s && s !== 'openid');
  return layout('ยินยอมให้ข้อมูล', `<main class="app">
<h1>ยินยอมให้ข้อมูล</h1>
<p>เว็บ <strong>${escape(w.q.get('client_id') ?? '')}</strong> ขอข้อมูลต่อไปนี้<br>หมายเลขอ้างอิง ${w.ref}</p>
<ul>${scopes.map((s) => `<li>${LABELS[s] ?? escape(s)}</li>`).join('')}</ul>
<form method="post" action="/mock/app?id=${id}">
<fieldset><legend>เข้าสู่ระบบเป็น</legend>
${PEOPLE.map((p, i) => `<label><input type="radio" name="person" value="${i}"${i ? '' : ' checked'}><span>${p.claims.name}<small>IAL ${p.claims.ial_level} ${p.how}</small></span></label>`).join('\n')}
</fieldset>
<button class="button">ยินยอม</button>
<button class="button plain" name="person" value="deny">ไม่ยินยอม</button>
</form>
</main>`);
}

const appMessage = (title: string, text: string) => layout(title, `<main class="app"><h1>${title}</h1><p>${text}</p></main>`);

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const phone = args.includes('--phone');
  const port = Number(args.find((a) => /^\d+$/.test(a)) ?? process.env.PORT ?? 9800);
  try {
    const { url } = await startMock(port, { phone });
    console.log(`Mock Tang Rath: ${url}\nใช้ค่านี้เป็น issuer client ID ใส่อะไรก็ได้ ส่วน client secret คือ ${SECRET}`);
    if (!phone) console.log('อยากสแกน QR ด้วยมือถือ ให้เติม --phone');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'EADDRINUSE') throw e;
    console.error(`พอร์ต ${port} มีโปรแกรมอื่นใช้อยู่ ลองพอร์ตอื่น เช่น ${port + 1} แล้วตั้ง TANGRATH_ISSUER=http://localhost:${port + 1} ให้เว็บด้วย`);
    process.exitCode = 1;
  }
}
