// node examples/node.ts   (start the mock first: npm run mock)
// A whole login: button, Tang Rath, your own session, a page for members, and logging out.
import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { maskCitizenId, TangRath, TangRathError, type LoginSession } from '../src/index.ts'; // in your project: from 'tangrath-login'

const redirectUri = process.env.TANGRATH_REDIRECT_URI ?? 'http://localhost:3000/callback';
const tangrath = new TangRath({
  clientId: process.env.TANGRATH_CLIENT_ID ?? 'demo',
  clientSecret: process.env.TANGRATH_CLIENT_SECRET ?? 'demo',
  redirectUri,
  issuer: process.env.TANGRATH_ISSUER ?? 'http://localhost:9800',
});

// Both live in memory, so a restart logs everyone out. Use your database or Redis for a real site.
const logins = new Map<string, { login: LoginSession; expires: number }>();
const sessions = new Map<string, { name: string; citizenId: string; idToken: string; expires: number }>();
const LOGIN_SECONDS = 600;
const SESSION_SECONDS = 8 * 3600;

const secure = redirectUri.startsWith('https:') ? ' Secure;' : '';
const cookie = (name: string, value: string, seconds: number) => `${name}=${value}; Max-Age=${seconds}; Path=/; HttpOnly;${secure} SameSite=Lax`;
const readCookie = (req: IncomingMessage, name: string) => new RegExp(`(?:^|; )${name}=([\\w-]+)`).exec(req.headers.cookie ?? '')?.[1] ?? '';
const escape = (s = '') => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function keep<T extends { expires: number }>(map: Map<string, T>, value: T): string {
  for (const [k, v] of map) if (v.expires < Date.now()) map.delete(k);
  const id = randomBytes(32).toString('base64url');
  map.set(id, value);
  return id;
}

function current(req: IncomingMessage) {
  const session = sessions.get(readCookie(req, 'session'));
  return session && session.expires > Date.now() ? session : undefined;
}

async function handle(req: IncomingMessage, res: ServerResponse) {
  const url = new URL('/' + (req.url ?? '').replace(/^\/+/, ''), redirectUri);
  const redirect = (location: string, ...cookies: string[]) => res.writeHead(303, { location, 'set-cookie': cookies, 'cache-control': 'no-store' }).end();

  switch (`${req.method} ${url.pathname}`) {
    case 'GET /login': {
      const { url: to, session: login } = tangrath.login();
      const id = keep(logins, { login, expires: Date.now() + LOGIN_SECONDS * 1000 });
      return redirect(to, cookie('login', id, LOGIN_SECONDS));
    }

    case 'GET /callback': {
      const id = readCookie(req, 'login');
      const saved = logins.get(id);
      logins.delete(id); // one login, one callback
      try {
        const { user, tokens } = await tangrath.callback(url, saved && saved.expires > Date.now() ? saved.login : undefined);
        // Look up or create the member in your database here, by user.citizenId.
        const session = keep(sessions, { name: user.name, citizenId: user.citizenId, idToken: tokens.idToken, expires: Date.now() + SESSION_SECONDS * 1000 });
        return redirect('/', cookie('login', '', 0), cookie('session', session, SESSION_SECONDS));
      } catch (e) {
        if (!(e instanceof TangRathError)) throw e;
        console.error(e.code, e.message);
        return redirect(`/?error=${e.code}`, cookie('login', '', 0));
      }
    }

    // POST, so that a link or an image on another site cannot log people out.
    case 'POST /logout': {
      const session = current(req);
      sessions.delete(readCookie(req, 'session'));
      // Log out at DGA too, or the next person on this computer gets in without scanning.
      return redirect(session ? tangrath.logoutUrl(session.idToken, new URL('/', redirectUri).href) : '/', cookie('session', '', 0));
    }

    case 'GET /': {
      const user = current(req);
      const error = url.searchParams.get('error');
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(page(user ? member(user) : guest(error)));
    }
  }
  res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' }).end('ไม่พบหน้านี้');
}

const MESSAGES: Record<string, string> = {
  denied: 'คุณยกเลิกการเข้าสู่ระบบ กดปุ่มด้านล่างเพื่อลองใหม่',
  state: 'การเข้าสู่ระบบหมดเวลา กดปุ่มด้านล่างเพื่อเริ่มใหม่',
  ial: 'บัญชีนี้ยังไม่ได้พิสูจน์ตัวตนถึงระดับที่เว็บนี้ต้องการ ยืนยันตัวตนในแอปทางรัฐก่อน แล้วลองใหม่',
  http: 'ติดต่อระบบทางรัฐไม่ได้ รอสักครู่แล้วลองใหม่',
};

const guest = (error: string | null) => `<h1>เข้าสู่ระบบ</h1>
${error === null ? '' : `<p role="alert">${MESSAGES[error] ?? 'เข้าสู่ระบบไม่สำเร็จ กดปุ่มด้านล่างเพื่อลองใหม่'}</p>`}
<p>ใช้บัญชีทางรัฐที่มีอยู่ ไม่ต้องจำรหัสผ่านใหม่</p>
<a class="button" href="/login">เข้าสู่ระบบด้วยทางรัฐ</a>
<p class="note">เว็บนี้จะขอชื่อและเลขประจำตัวประชาชนของคุณ</p>`;

const member = (user: { name: string; citizenId: string }) => `<h1>สวัสดี ${escape(user.name)}</h1>
<p>เลขประจำตัวประชาชน ${maskCitizenId(user.citizenId)}</p>
<form method="post" action="/logout"><button class="button">ออกจากระบบ</button></form>`;

const page = (body: string) => `<!doctype html>
<html lang="th">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ตัวอย่างเข้าสู่ระบบด้วยทางรัฐ</title>
<style>
  :root { color-scheme: light dark }
  body { max-width: 26rem; margin: 18vh auto 2rem; padding: 0 1.5rem; font: 1.125rem/1.65 system-ui, sans-serif; color: light-dark(#12202f, #e8edf2); background: light-dark(#fff, #10181f) }
  h1 { margin: 0 0 .75rem; font-size: 2rem; line-height: 1.35; text-wrap: balance; overflow-wrap: anywhere }
  p { margin: 0 0 1.5rem }
  .button { display: block; box-sizing: border-box; width: 100%; padding: .85rem 1rem; border: 0; border-radius: .5rem; font: inherit; font-weight: 600; text-align: center; text-decoration: none; color: #fff; background: #14614f; cursor: pointer; touch-action: manipulation }
  .button:hover { background: #0d4538 }
  .button:focus-visible { outline: 3px solid light-dark(#12202f, #fff); outline-offset: 3px }
  .note { margin-top: 1rem; font-size: 1rem; color: light-dark(#4a5866, #aab6c2) }
  [role=alert] { padding: .75rem 1rem; border-radius: .5rem; color: light-dark(#7a1c12, #ffd9d3); background: light-dark(#fdecea, #4a1d17) }
</style>
<main>${body}</main>
</html>`;

const { port } = new URL(redirectUri);
createServer((req, res) => {
  handle(req, res).catch((e) => {
    console.error(e);
    if (!res.headersSent) res.writeHead(500);
    res.end();
  });
}).listen(Number(process.env.PORT || port || 3000), () => console.log(new URL('/', redirectUri).href));
