import { redirect } from 'next/navigation';
import { maskCitizenId, TangRathError, type LoginSession } from 'tangrath-login';
import { clear, load, save } from '@/lib/session';
import { tangrath } from '@/lib/tangrath';

export async function GET(request: Request) {
  const login = await load<LoginSession>('login');
  await clear('login'); // one login, one callback
  let to = '/';
  try {
    const { user, tokens } = await tangrath().callback(new URL(request.url).searchParams, login);
    // Look up or create the member in your database here, by user.citizenId.
    await save('session', { name: user.name, citizenId: maskCitizenId(user.citizenId) }, 3600);
    await save('id_token', tokens.idToken, 3600); // for logging out
  } catch (e) {
    if (!(e instanceof TangRathError)) throw e;
    console.error(e.code, e.message);
    to = `/?error=${e.code}`;
  }
  redirect(to); // outside the try, because redirect() works by throwing
}
