<?php
/**
 * Proof of concept only: a fixed key (written by install.php) stands in for passkeys, and there is no rate limiting.
 * POST key=…    → creates a session file and its cookie, redirects to /.
 * POST logout=1 → deletes the session file, expires the cookie.
 * The functions come from gate/prepend.php, which PHP runs first.
 */
declare(strict_types=1);

$config = gate_config();
$https = ($_SERVER['HTTPS'] ?? '') === 'on';
$cookieOptions = ['path' => '/', 'httponly' => true, 'samesite' => 'Lax', 'secure' => $https];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (isset($_POST['logout'])) {
        $id = gate_cookie_id();
        if ($id !== null) {
            @unlink(gate_session_file($id));
        }
        setcookie($config['cookie'], '', ['expires' => 1] + $cookieOptions);
        header('Location: /__gate/login.php', true, 303);
        exit;
    }
    if (hash_equals($config['key'], (string) ($_POST['key'] ?? ''))) {
        $id = bin2hex(random_bytes(32));
        touch(gate_session_file($id));
        chmod(gate_session_file($id), 0600);
        setcookie($config['cookie'], $id, $cookieOptions);
        header('Location: /', true, 303);
        exit;
    }
    sleep(1);
    http_response_code(403);
}
?><!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Gate (proof of concept)</title></head>
<body>
<form method="post">
    <label>Key <input type="password" name="key" autocomplete="off"></label>
    <button>Sign in</button>
</form>
<form method="post"><button name="logout" value="1">Sign out</button></form>
</body>
</html>
