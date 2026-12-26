# เข้าสู่ระบบด้วยทางรัฐ สำหรับ TypeScript, JavaScript, PHP, Go และ Java

[English](README.en.md) · [ลองใน 1 นาที](#ลองใน-1-นาที-ไม่ต้องมี-client-id) · [ใส่ในเว็บของคุณ](#ใส่ในเว็บของคุณ) · [ใช้กับระบบจริง](#ใช้กับระบบจริง) · [ปัญหาที่เจอบ่อย](#ปัญหาที่เจอบ่อย)

[![ci](https://github.com/nuttakulsv/tangrath-login/actions/workflows/ci.yml/badge.svg)](https://github.com/nuttakulsv/tangrath-login/actions/workflows/ci.yml)

เพิ่มปุ่ม "เข้าสู่ระบบด้วยทางรัฐ" ให้เว็บของคุณ ผู้ใช้สแกน QR ด้วยแอปทางรัฐ แล้วเว็บได้ชื่อกับเลขประจำตัวประชาชน มีตัวจำลองให้รันในเครื่อง เขียนและเทสต์ได้เลยระหว่างรอ client ID

![สี่ขั้นตอน: เว็บของคุณ หน้า QR ของตัวจำลอง หน้ายินยอมบนมือถือ และหน้าที่ล็อกอินแล้ว](docs/login.webp)

```ts
const { url, session } = tangrath.login();                    // พาผู้ใช้ไปหน้าทางรัฐ
const { user } = await tangrath.callback(req.url, session);   // กลับมาพร้อมข้อมูลผู้ใช้
user.citizenId   // เลขประจำตัวประชาชนที่ยืนยันแล้ว
user.name        // ชื่อ-นามสกุล
user.ial         // ระดับการพิสูจน์ตัวตน เช่น 2.3
```

| | ติดตั้ง | ต้องใช้ | ไลบรารีอื่นที่พ่วงมา |
|---|---|---|---|
| TypeScript / JavaScript | `npm i github:nuttakulsv/tangrath-login` | Node 20+ | ไม่มี |
| PHP | [Composer](#php) | PHP 8.1+ | ไม่มี |
| Go | `go get github.com/nuttakulsv/tangrath-login/go` | Go 1.22+ | ไม่มี |
| Java | [JitPack](#java) | Java 17+ | Jackson |

## ลองใน 1 นาที ไม่ต้องมี client ID

ต้องมี Node 24

```bash
git clone https://github.com/nuttakulsv/tangrath-login && cd tangrath-login
npm run demo
```

เปิดลิงก์ที่ขึ้นในหน้าต่าง กดเข้าสู่ระบบ แล้วกดปุ่มใต้ QR ลองเลือกให้ครบสามคน คนที่สามยังไม่ได้พิสูจน์ตัวตน เว็บจะไม่ให้เข้า

**อยากสแกนด้วยมือถือ** ใช้ `npm run demo -- --phone` แล้วสแกนด้วยกล้องธรรมดา มือถือต้องต่อ Wi-Fi เดียวกัน (แอปทางรัฐจริงสแกน QR นี้ไม่ได้)

**ใช้กับโปรเจกต์ของคุณ** รันเฉพาะตัวจำลองด้วย `npm run mock` แล้วตั้ง issuer เป็น `http://localhost:9800` client ID ใส่อะไรก็ได้ ส่วน secret คือ `demo`

อยากรู้ว่าโค้ดคุณปฏิเสธ token ปลอมไหม ให้ตั้ง client ID เป็น `bad-signature`, `bad-nonce`, `bad-audience`, `expired` หรือ[ตัวอื่น ๆ](src/mock.ts)

## สามเรื่องที่คนพลาดบ่อย

**1. ต้องแปลง client secret ก่อนส่ง** ถ้าส่งค่าที่ได้จาก DGA ไปตรง ๆ จะได้แค่ `invalid_client` โดยไม่บอกเหตุผล [ตัวอย่าง PHP](https://github.com/DGA-Thailand/digitalId-relying-party-php/blob/dev/Utility.php) ของ DGA แปลงด้วย MD5 ต่อท้าย `EGA` 7 รอบ ไลบรารีนี้ทำให้แล้ว ใส่ secret ตามที่ได้รับมาได้เลย

**2. ล็อกอินได้ ไม่ได้แปลว่ายืนยันตัวตนแล้ว** บัญชีของ DGA สมัครได้โดยไม่พิสูจน์ตัวตน ไลบรารีนี้จึงไม่รับคนที่ IAL ต่ำกว่า 1.3 หรือเลขบัตรที่ยังไม่ยืนยัน งานเกี่ยวกับเงินควรตั้ง `minIal: 2.3`

| IAL | พิสูจน์ตัวตนด้วย ([คู่มือ DGA](https://github.com/DGA-Thailand/kb/blob/main/src/content/docs/digital-id/2.registration.mdx)) |
|---|---|
| ต่ำกว่า 1.3 | ไม่ได้พิสูจน์ |
| 1.3 | ข้อมูลหน้าบัตรกับเลขหลังบัตร หรือ NDID |
| 2.3 | แสดงตนต่อเจ้าหน้าที่ แล้วใช้แอปของกรมการปกครอง |

**3. ออกจากเว็บคุณแล้ว ยังไม่ได้ออกจาก DGA** คนถัดไปที่ใช้คอมเครื่องเดียวกันอาจกดเข้าได้โดยไม่ต้องสแกน ให้ส่งผู้ใช้ไปที่ `logoutUrl()` หลังลบเซสชันของคุณ

## การล็อกอินทำงานยังไง

```mermaid
sequenceDiagram
  actor U as ผู้ใช้
  participant W as เว็บของคุณ
  participant D as DGA Digital ID
  U->>W: กด "เข้าสู่ระบบด้วยทางรัฐ"
  W->>D: login() พาผู้ใช้ไปหน้า QR
  U->>D: สแกนด้วยแอปทางรัฐ และยินยอม
  D->>W: กลับมาที่ /callback พร้อม code
  W->>D: callback() แลก token และขอข้อมูลผู้ใช้
  W->>W: ตรวจ token กับระดับ IAL
  W->>U: เปิดเซสชันของเว็บคุณ
```

ระบบที่อยู่เบื้องหลังคือ DGA Digital ID ซึ่งใช้ OpenID Connect ผู้ใช้จะเจอหน้านี้ของ DGA คุณไม่ต้องสร้าง QR เอง

<img src="docs/dga-page.webp" width="300" alt="หน้าลงชื่อเข้าใช้งานจริงของ DGA Digital ID รุ่นทดสอบ มีช่อง QR ซึ่งปิดไว้ และภาพสอนสแกนด้วยแอปทางรัฐ">

ภาพหน้าจอจริงของระบบทดสอบ ปิด QR ไว้ หน้าเดียวกันนี้มีช่องรหัสผ่านและปุ่ม ThaID ด้วย ผู้ใช้จึงอาจไม่ได้เข้าด้วยแอปทางรัฐทุกคน

## ใส่ในเว็บของคุณ

| ตัวอย่าง | มีอะไร |
|---|---|
| [Next.js](examples/nextjs) (App Router) | ปุ่ม, เซสชันในคุกกี้ที่เซ็นกำกับ, หน้าสมาชิก, ออกจากระบบทั้งสองฝั่ง |
| [Node](examples/node.ts) ไม่ใช้เฟรมเวิร์ก | เหมือนกัน แต่เก็บเซสชันในเซิร์ฟเวอร์ |
| [PHP](examples/php/index.php) ไม่ใช้เฟรมเวิร์ก | เหมือนกัน ใช้ `$_SESSION` |
| [Go](examples/go/main.go) | ล็อกอินและแสดงชื่อ |

สิ่งที่คุณต้องทำเอง

1. เก็บ `session` จาก `login()` ไว้กับผู้ใช้คนนั้นจนกว่าจะกลับมา ใช้ได้ครั้งเดียว
2. หลัง `callback()` สำเร็จ หาสมาชิกด้วย `user.citizenId` แล้วเปิดเซสชันของเว็บคุณ
3. ให้เซิร์ฟเวอร์หยิบเลขบัตรจากเซสชันเสมอ อย่าเชื่อเลขบัตรที่ส่งมากับฟอร์ม
4. แสดงเลขบัตรบนหน้าจอหรือเขียนลง log ให้ใช้ `maskCitizenId`

### TypeScript และ JavaScript

```js
import { TangRath, UAT } from 'tangrath-login';

const tangrath = new TangRath({
  clientId: process.env.TANGRATH_CLIENT_ID,         // Consumer-Key
  clientSecret: process.env.TANGRATH_CLIENT_SECRET, // ConsumerSecret ตามที่ได้รับมา
  redirectUri: 'https://example.go.th/callback',
  issuer: UAT,                                      // ไม่ใส่ = production
});
```

### PHP

```bash
composer config repositories.tangrath vcs https://github.com/nuttakulsv/tangrath-login
composer require nuttakulsv/tangrath-login
```

```php
use Nuttakulsv\TangRath\TangRath;

$tangrath = new TangRath($clientId, $clientSecret, 'https://example.go.th/callback', issuer: TangRath::UAT);

['url' => $url, 'session' => $_SESSION['login']] = $tangrath->login();   // แล้ว redirect ไป $url
$result = $tangrath->callback($_GET, $_SESSION['login'] ?? null);        // ใน /callback
$result['user']->citizenId;
```

ถ้าเคยคัดลอกตัวอย่าง PHP ของ DGA มา ให้ลบ `setVerifyHost(false)` กับ `setVerifyPeer(false)` ออกก่อนขึ้นระบบจริง สองบรรทัดนี้ปิดการตรวจใบรับรอง HTTPS

### Go

```go
client, err := tangrath.New(tangrath.Config{
    ClientID:     os.Getenv("TANGRATH_CLIENT_ID"),
    ClientSecret: os.Getenv("TANGRATH_CLIENT_SECRET"),
    RedirectURI:  "https://example.go.th/callback",
    Issuer:       tangrath.UAT,
})

url, session := client.Login()
user, tokens, err := client.Callback(ctx, r.URL.Query(), session)
```

### Java

```xml
<repository><id>jitpack.io</id><url>https://jitpack.io</url></repository>

<dependency>
  <groupId>com.github.nuttakulsv</groupId>
  <artifactId>tangrath-login</artifactId>
  <version>v1.0.0</version>
</dependency>
```

```java
var tangrath = new TangRath(new TangRath.Config(clientId, clientSecret, "https://example.go.th/callback", TangRath.UAT));

var login = tangrath.login();                                  // redirect ไป login.url() แล้วเก็บ login.session()
var result = tangrath.callback(code, state, error, session);
result.user().citizenId();
```

### ใช้ไลบรารี OpenID Connect ตัวอื่นอยู่แล้ว

Auth.js, Spring Security, Laravel Socialite หรือตัวอื่น ใช้ต่อได้ถ้ารองรับ OpenID Connect ตั้ง issuer ตามตารางด้านล่าง แล้วใส่ secret ที่ผ่าน `encodeSecret()` แทนค่าเดิม อย่าลืมเช็ก `ial_level` กับ `citizen_id_verified` เอง

## ข้อมูลที่ขอได้

ค่าเริ่มต้นขอ `openid citizen_id citizen_id_verified given_name family_name ial_level` ขออย่างอื่นเพิ่มได้ใน `scopes` ถ้า DGA เปิดให้คุณ

| scope | ข้อมูล |
|---|---|
| `citizen_id` `citizen_id_verified` | เลขประจำตัวประชาชน และผลการยืนยัน |
| `given_name` `middle_name` `family_name` `name` | ชื่อ |
| `ial_level` | ระดับการพิสูจน์ตัวตน |
| `birthdate` `citizen_address` | วันเกิด ที่อยู่ |
| `email` `email_verified` `phone_number` `phone_number_verified` | ช่องทางติดต่อ |
| `juristic_id` `juristic_name` `passport_id` | นิติบุคคล และชาวต่างชาติ |

ค่าที่ไม่มีช่องของตัวเองอยู่ใน `user.claims` ดูรายชื่อเต็มได้จาก [discovery](https://connect.egov.go.th/.well-known/openid-configuration)

นิติบุคคลและชาวต่างชาติอาจไม่มีเลขประจำตัวประชาชน เช็กก่อนใช้ `citizenId`

## ใช้กับระบบจริง

1. ติดต่อ DGA (สพร.) ที่ contact@dga.or.th หรือ 0 2612 6060 ขอเชื่อมต่อ DGA Digital ID
2. แจ้ง `redirectUri`, URL ที่ให้กลับมาหลังออกจากระบบ และ scope ที่ต้องใช้
3. ได้ Consumer-Key กับ ConsumerSecret มาใส่แทนค่าของตัวจำลอง

เอกสารของ DGA พูดถึงหน่วยงานรัฐเป็นหลัก ผมไม่พบประกาศว่าเอกชนขอได้หรือไม่ ให้ถาม DGA โดยตรง ถ้าเป็นเอกชน ลองดู [ThaID](https://github.com/nuttakulsv/thaid) ซึ่งเปิดให้นิติบุคคลขอใช้

| | issuer |
|---|---|
| ตัวจำลอง | `http://localhost:9800` |
| ทดสอบ (UAT) | `https://connect.dga.or.th` |
| production | `https://connect.egov.go.th` |

### แล้ว mini app ในแอปทางรัฐล่ะ

เป็นคนละระบบกัน repo นี้ใช้กับเว็บที่เปิดในเบราว์เซอร์ ส่วน mini app เปิดอยู่ในแอปทางรัฐ แอปจะส่ง `appId` กับ `mToken` มาทาง URL แล้วเซิร์ฟเวอร์ของคุณเอาไปแลกข้อมูลผู้ใช้กับ DGA คู่มือส่วนนั้นไม่ได้เปิดเป็นสาธารณะแล้ว ต้องขอจาก DGA

## ปัญหาที่เจอบ่อย

| อาการ | สาเหตุ |
|---|---|
| `invalid_client` | ใช้ค่าของ UAT กับ production, secret ผิด หรือแปลง secret ซ้ำสองรอบ |
| เจอหน้า error ของ DGA แทนหน้า QR | `redirectUri` ไม่ตรงกับที่ลงทะเบียนทุกตัวอักษร หรือขอ scope ที่ไม่ได้รับอนุญาต |
| ผิดพลาดแบบ `ial` ว่า missing | ไม่ได้ขอ scope `ial_level` หรือ DGA ไม่ได้เปิดให้ |
| ผิดพลาดแบบ `state` | คุกกี้หาย มักเกิดจาก `SameSite=Strict` ให้ใช้ `Lax` หรือผู้ใช้รีเฟรชหน้า callback |
| ออกจากระบบแล้วไม่กลับมาที่เว็บ | URL ที่ส่งให้ `logoutUrl()` ยังไม่ได้ลงทะเบียนกับ DGA |

ข้อผิดพลาดมีห้าแบบ: `denied` ผู้ใช้กดยกเลิก, `state` ไม่ใช่การล็อกอินเดียวกัน, `token` ตรวจ token ไม่ผ่าน, `ial` พิสูจน์ตัวตนไม่ถึงระดับ, `http` ติดต่อ DGA ไม่ได้

## ทดสอบถึงไหนแล้ว

- ทั้งสี่ภาษาทดสอบกับตัวจำลองเดียวกัน รวมถึง token เสีย ข้อมูลของคนอื่น และบัญชีที่ยังไม่พิสูจน์ตัวตน
- ตัวอย่าง Node, Next.js และ PHP มี[เทสต์](test/login-flow.ts)ที่ล็อกอิน ออกจากระบบ ใช้ callback ซ้ำ และเปิด callback จากเบราว์เซอร์อื่น
- ทุกวันจันทร์ CI เทียบ endpoint, scope และกุญแจกับเซิร์ฟเวอร์จริงของ DGA ทั้ง UAT และ production
- **ยังไม่เคยล็อกอินด้วยบัญชีจริง** เพราะต้องมี client ID จาก DGA วิธีแปลง secret มาจากตัวอย่างของ DGA ที่เผยแพร่ไว้ตั้งแต่ปี 2564 ถ้า DGA แจ้งว่าไม่ต้องแปลงแล้ว ให้ตั้ง `rawSecret: true` ถ้าลองกับของจริงแล้ว ช่วย[เล่าผลให้ฟัง](https://github.com/nuttakulsv/tangrath-login/issues)หน่อย

โปรเจกต์นี้ไม่เกี่ยวข้องกับ DGA หรือแอปทางรัฐ ข้อมูลมาจากระบบ discovery และ[ตัวอย่างโค้ด](https://github.com/DGA-Thailand)ที่ DGA เผยแพร่

## โปรเจกต์อื่นสำหรับนักพัฒนาไทย

[thai-tax-id](https://github.com/nuttakulsv/thai-tax-id) ค้นบริษัทจากเลขผู้เสียภาษี · [thai-etax-invoice](https://github.com/nuttakulsv/thai-etax-invoice) XML ของ e-Tax Invoice · [thaid](https://github.com/nuttakulsv/thaid) เข้าสู่ระบบด้วย ThaID · [moph-provider-id](https://github.com/nuttakulsv/moph-provider-id) Provider ID ของกระทรวงสาธารณสุข · [bahttext](https://github.com/nuttakulsv/bahttext) แปลงเงินเป็นตัวอักษรไทย

MIT
