<?php

declare(strict_types=1);

namespace BackofficeGate;

final class Http
{
    private const MAX_BODY = 65536;

    public static function clientIp(): string
    {
        return (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    }

    /**
     * Requests that change something must come from the gate's own pages: same origin, JSON body.
     * A cross-site form cannot send `Content-Type: application/json` without a CORS preflight, which is never granted.
     */
    public static function isSameOriginJson(Config $config): bool
    {
        return ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST'
            && ($_SERVER['HTTP_ORIGIN'] ?? '') === $config->origin()
            && str_starts_with(strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? '')), 'application/json');
    }

    /** @return array<string, mixed> */
    public static function jsonBody(): array
    {
        $raw = file_get_contents('php://input', false, null, 0, self::MAX_BODY + 1);
        if ($raw === false || strlen($raw) > self::MAX_BODY) {
            return [];
        }
        $data = json_decode($raw, true);
        return is_array($data) ? $data : [];
    }

    /** @param array<string, mixed> $data */
    public static function json(array $data, int $status = 200): never
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        exit;
    }

    public static function setSessionCookie(Config $config, string $id): void
    {
        setcookie($config->cookieName(), $id, [
            'expires' => time() + (int) $config->get('session_duration'),
            'path' => '/',
            'secure' => $config->https(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    public static function clearSessionCookie(Config $config): void
    {
        setcookie($config->cookieName(), '', [
            'expires' => 1, 'path' => '/', 'secure' => $config->https(), 'httponly' => true, 'samesite' => 'Lax',
        ]);
        self::clearPassCookie($config);
    }

    /**
     * A pass (Passes): sent by the browser on requests from other sites too, until it ends. Always `Secure`: browsers
     * refuse `SameSite=None` without it (over plain HTTP, they accept it from localhost only, as in the bench).
     */
    public static function setPassCookie(Config $config, string $id, int $expires): void
    {
        setcookie($config->passCookieName(), $id, [
            'expires' => $expires, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'None',
        ]);
    }

    public static function clearPassCookie(Config $config): void
    {
        setcookie($config->passCookieName(), '', [
            'expires' => 1, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'None',
        ]);
    }

    /** Headers for the gate's HTML pages. */
    public static function pageHeaders(): void
    {
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store');
        header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            . "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: no-referrer');
        header('X-Content-Type-Options: nosniff');
    }
}
