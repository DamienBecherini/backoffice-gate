<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Locks 2 and 3: called before the application (auto_prepend_file, a line at the top of wp-config.php, a must-use
 * plugin). Lets the request through or ends it. Loads no third-party library, so it cannot clash with the
 * application's own dependencies.
 */
final class Gate
{
    private static bool $checked = false;

    public static function enforce(string $dataDir): void
    {
        // Command line (WP-CLI, cron scripts): not a web request; whoever runs it already has the account.
        if (PHP_SAPI === 'cli' || self::$checked) {
            return;
        }
        self::$checked = true;

        $config = Config::load($dataDir);
        $path = Paths::normalize((string) ($_SERVER['REQUEST_URI'] ?? '/'));
        if (!Paths::isProtected($config, $path)) {
            return;
        }
        $session = (new Sessions($config))->get($_COOKIE[$config->cookieName()] ?? null);
        if ($session !== null) {
            return;
        }
        $token = $_SERVER['HTTP_X_GATE_TOKEN'] ?? null;
        if ($token !== null && (new Tokens($config))->allows($token, (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'), $path) !== null) {
            return;
        }
        self::deny($path);
    }

    private static function deny(string $path): never
    {
        header('Cache-Control: no-store');
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        if ($method === 'GET' || $method === 'HEAD') {
            header('Location: ' . Paths::GATE_PREFIX . 'login.php?next=' . str_replace('%2F', '/', rawurlencode($path)), true, 302);
        } else {
            http_response_code(401);
            header('Content-Type: text/plain; charset=utf-8');
            echo "Sign-in required.\n";
        }
        exit;
    }
}
