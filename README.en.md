# Log in with Tang Rath (ทางรัฐ) for TypeScript, JavaScript, PHP, Go and Java

[ภาษาไทย](README.md)

Tang Rath is the Thai government's citizen app, run by the Digital Government Development Agency (DGA). This adds a "log in with Tang Rath" button to your website: people scan a QR code with the app, and you get their name and verified citizen ID. A mock server is included, so you can build and test before DGA gives you a client ID.

![Four steps: your site, the mock QR page, consent on the phone, logged in](docs/login.webp)

```bash
git clone https://github.com/nuttakulsv/tangrath-login && cd tangrath-login
npm run demo     # needs Node 24
```

```ts
import { TangRath, UAT } from 'tangrath-login'; // npm i github:nuttakulsv/tangrath-login

const tangrath = new TangRath({ clientId, clientSecret, redirectUri: 'https://example.go.th/callback', issuer: UAT });

const { url, session } = tangrath.login();                    // redirect to url, keep session
const { user } = await tangrath.callback(req.url, session);   // user.citizenId, user.name, user.ial
```

The [Thai README](README.md#ใส่ในเว็บของคุณ) has the same for PHP, Go and Java, and examples for Next.js, Node, PHP and Go.

## Three things that catch people out

1. **The client secret must be converted before it is sent.** DGA's own samples run it through MD5 with the salt `EGA` seven times. Sent as it is, you only get `invalid_client`. This library converts it for you.
2. **Logged in does not mean identified.** Accounts can be opened without proof of identity. By default anyone below assurance level (IAL) 1.3, or with an unverified citizen ID, is refused. Set `minIal: 2.3` for anything involving money.
3. **Logging out of your site does not log people out at DGA.** Redirect to `logoutUrl()` after ending your own session.

## Servers

| | issuer |
|---|---|
| Mock | `http://localhost:9800` (any client ID, secret `demo`) |
| UAT | `https://connect.dga.or.th` |
| Production | `https://connect.egov.go.th` |

Ask DGA for a client ID at contact@dga.or.th. Their documents are written for government agencies, and I found nothing public on whether private companies can apply.

## What has been tested

All four languages run against the same mock, including forged tokens and unproven accounts. CI compares the endpoints, scopes and keys with DGA's real servers every week. **Nobody has logged in with a real account yet**, because that needs a client ID. If you have one, please [tell me how it went](https://github.com/nuttakulsv/tangrath-login/issues).

Mini apps inside the Tang Rath app use a different system, which this does not cover. Not affiliated with DGA. MIT.
