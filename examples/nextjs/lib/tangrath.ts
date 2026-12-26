import { TangRath } from 'tangrath-login';

const env = (name: string) => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set, see .env.example`);
  return value;
};

// Made on first use, because "next build" loads this file without your secrets.
let client: TangRath | undefined;
export const tangrath = () =>
  (client ??= new TangRath({
    clientId: env('TANGRATH_CLIENT_ID'),
    clientSecret: env('TANGRATH_CLIENT_SECRET'),
    redirectUri: env('TANGRATH_REDIRECT_URI'),
    issuer: process.env.TANGRATH_ISSUER, // empty means production
  }));
