import { clear, load } from '@/lib/session';
import { tangrath } from '@/lib/tangrath';

// POST, so that a link or an image on another site cannot log people out.
export async function POST() {
  const idToken = await load<string>('id_token');
  await clear('session');
  await clear('id_token');
  // Log out at DGA too, or the next person on this computer gets in without scanning.
  const home = new URL('/', process.env.TANGRATH_REDIRECT_URI).href;
  return new Response(null, { status: 303, headers: { location: idToken ? tangrath().logoutUrl(idToken, home) : '/' } });
}
