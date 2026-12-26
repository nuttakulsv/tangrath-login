// npm run demo              the example and the mock together, on ports that are free
// npm run demo -- --phone   the same, and a phone on your Wi-Fi can scan the QR code
import { createServer } from 'node:net';
import { SECRET, startMock } from '../src/mock.ts';

const isFree = (port: number) =>
  new Promise<boolean>((resolve) => {
    const s = createServer().once('error', () => resolve(false)).listen(port, () => s.close(() => resolve(true)));
  });
let port = 3000;
while (!(await isFree(port))) port++;

const { url } = await startMock(0, { phone: process.argv.includes('--phone') });
Object.assign(process.env, { TANGRATH_ISSUER: url, TANGRATH_REDIRECT_URI: `http://localhost:${port}/callback`, TANGRATH_CLIENT_ID: 'demo', TANGRATH_CLIENT_SECRET: SECRET, PORT: String(port) });
console.log('เปิดในเบราว์เซอร์:');
await import('./node.ts');
