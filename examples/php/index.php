<?php
// php -S localhost:3000 examples/php/index.php   (start the mock first: npm run mock)
declare(strict_types=1);

use Nuttakulsv\TangRath\{TangRath, TangRathException};

// In your project: require 'vendor/autoload.php';
foreach (['TangRathException', 'User', 'TangRath'] as $class) {
    require_once __DIR__ . "/../../php/src/$class.php";
}

$redirectUri = getenv('TANGRATH_REDIRECT_URI') ?: 'http://localhost:3000/callback';
$tangrath = new TangRath(
    clientId: getenv('TANGRATH_CLIENT_ID') ?: 'demo',
    clientSecret: getenv('TANGRATH_CLIENT_SECRET') ?: 'demo',
    redirectUri: $redirectUri,
    issuer: getenv('TANGRATH_ISSUER') ?: 'http://localhost:9800',
);

session_start([
    'use_strict_mode' => true,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax', // "Strict" would lose the session on the way back from DGA
    'cookie_secure' => str_starts_with($redirectUri, 'https:'),
]);
header('Cache-Control: no-store');

function go(string $to): never
{
    header("Location: $to", true, 303);
    exit;
}

switch ($_SERVER['REQUEST_METHOD'] . ' ' . parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)) {
    case 'GET /login':
        ['url' => $url, 'session' => $_SESSION['login']] = $tangrath->login();
        go($url);

    case 'GET /callback':
        $login = $_SESSION['login'] ?? null;
        unset($_SESSION['login']); // one login, one callback
        try {
            $result = $tangrath->callback($_GET, $login);
        } catch (TangRathException $e) {
            error_log("$e->reason {$e->getMessage()}");
            go("/?error=$e->reason");
        }
        session_regenerate_id(true); // so that nobody can use an ID from before the login
        // Look up or create the member in your database here, by $result['user']->citizenId.
        $_SESSION['user'] = ['name' => $result['user']->name, 'citizenId' => $result['user']->citizenId, 'idToken' => $result['idToken']];
        go('/');

    // POST, so that a link or an image on another site cannot log people out.
    case 'POST /logout':
        $idToken = $_SESSION['user']['idToken'] ?? null;
        $_SESSION = [];
        session_destroy();
        // Log out at DGA too, or the next person on this computer gets in without scanning.
        go($idToken === null ? '/' : $tangrath->logoutUrl($idToken, preg_replace('#(?<=[^/:])/.*$#', '/', $redirectUri)));

    case 'GET /':
        break;

    default:
        http_response_code(404);
        exit('ไม่พบหน้านี้');
}

$user = $_SESSION['user'] ?? null;
$error = $_GET['error'] ?? null;
$messages = [
    'denied' => 'คุณยกเลิกการเข้าสู่ระบบ กดปุ่มด้านล่างเพื่อลองใหม่',
    'state' => 'การเข้าสู่ระบบหมดเวลา กดปุ่มด้านล่างเพื่อเริ่มใหม่',
    'ial' => 'บัญชีนี้ยังไม่ได้พิสูจน์ตัวตนถึงระดับที่เว็บนี้ต้องการ ยืนยันตัวตนในแอปทางรัฐก่อน แล้วลองใหม่',
    'http' => 'ติดต่อระบบทางรัฐไม่ได้ รอสักครู่แล้วลองใหม่',
];
?>
<!doctype html>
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
<main>
<?php if ($user): ?>
  <h1>สวัสดี <?= htmlspecialchars($user['name']) ?></h1>
  <p>เลขประจำตัวประชาชน <?= TangRath::maskCitizenId($user['citizenId']) ?></p>
  <form method="post" action="/logout"><button class="button">ออกจากระบบ</button></form>
<?php else: ?>
  <h1>เข้าสู่ระบบ</h1>
  <?php if (is_string($error)): ?><p role="alert"><?= $messages[$error] ?? 'เข้าสู่ระบบไม่สำเร็จ กดปุ่มด้านล่างเพื่อลองใหม่' ?></p><?php endif ?>
  <p>ใช้บัญชีทางรัฐที่มีอยู่ ไม่ต้องจำรหัสผ่านใหม่</p>
  <a class="button" href="/login">เข้าสู่ระบบด้วยทางรัฐ</a>
  <p class="note">เว็บนี้จะขอชื่อและเลขประจำตัวประชาชนของคุณ</p>
<?php endif ?>
</main>
</html>
