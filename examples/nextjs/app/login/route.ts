import { redirect } from 'next/navigation';
import { save } from '@/lib/session';
import { tangrath } from '@/lib/tangrath';

export async function GET() {
  const { url, session } = tangrath().login();
  await save('login', session, 600);
  redirect(url);
}
