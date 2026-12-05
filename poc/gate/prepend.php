<?php
/**
 * Proof of concept: run by PHP before every requested script (auto_prepend_file, set in .user.ini by install.php).
 * Proves that it covers every PHP file, including files called directly, and that it can refuse a request on its own,
 * even where Apache lets it through (/prepend-test/ is left open by the .htaccess on purpose).
 *
 * GATE_DATA is defined by the stub install.php writes in the data directory, which then requires this file.
 */
declare(strict_types=1);

header('X-Gate-Prepend: 1');

function gate_config(): array
{
    static $config = null;
    return $config ??= require GATE_DATA . '/config.php';
}

/** Session id from the cookie, if it has the expected format (64 hex characters): never a path. */
function gate_cookie_id(): ?string
{
    $value = $_COOKIE[gate_config()['cookie']] ?? '';
    return is_string($value) && preg_match('/\A[a-f0-9]{64}\z/', $value) ? $value : null;
}

function gate_session_file(string $id): string
{
    return GATE_DATA . '/sessions/' . $id;
}

/** Valid session: its file exists and is younger than the session duration; an expired file is deleted. */
function gate_session_valid(): bool
{
    $id = gate_cookie_id();
    if ($id === null) {
        return false;
    }
    $file = gate_session_file($id);
    clearstatcache(true, $file);
    $mtime = @filemtime($file);
    if ($mtime === false) {
        return false;
    }
    if (time() - $mtime > gate_config()['duration']) {
        @unlink($file);
        return false;
    }
    return true;
}

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
if (str_starts_with($path, '/__gate/') || gate_session_valid()) {
    return;
}

http_response_code(403);
header('Content-Type: text/plain; charset=utf-8');
echo "blocked-by-prepend\n";
exit;
