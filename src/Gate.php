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
    /** Headers some applications read to treat a request as another method: never with a token (its methods are limited). */
    public const METHOD_OVERRIDE_HEADERS = ['X-HTTP-Method-Override', 'X-HTTP-Method', 'X-Method-Override'];

    private const PAGES = ['api.php', 'enroll.php', 'login.php'];

    private static bool $checked = false;

    /** @var array<string, mixed>|null */
    private static ?array $token = null;

    public static function enforce(string $dataDir): void
    {
        // Command line (WP-CLI, cron scripts): not a web request; whoever runs it already has the account.
        if (PHP_SAPI === 'cli' || self::$checked) {
            return;
        }
        self::$checked = true;

        $config = Config::load($dataDir);
        if (self::isGatePage()) {
            return;
        }
        $path = Paths::normalize((string) ($_SERVER['REQUEST_URI'] ?? '/'));
        if (preg_match('/[\x00-\x1f\x7f]/', $path) === 1) {
            self::deny('/');
        }
        if (!Paths::isProtected($config, $path)) {
            return;
        }
        $sessions = new Sessions($config);
        if ($sessions->get($_COOKIE[$config->cookieName()] ?? null) !== null) {
            return;
        }
        // A pass: the same person, for a request from another site (the session cookie is SameSite=Lax).
        $pass = $_COOKIE[$config->passCookieName()] ?? null;
        if ($pass !== null && (new Passes($config, $sessions))->get($pass) !== null) {
            return;
        }
        $token = $_SERVER['HTTP_X_GATE_TOKEN'] ?? null;
        if ($token !== null && !self::overridesMethod()) {
            self::$token = (new Tokens($config))->allows($token, (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'), $path);
            if (self::$token !== null) {
                return;
            }
        }
        self::deny($path);
    }

    /**
     * The token that let this request through, null when it was a session (or nothing was checked). The application
     * side (the WordPress must-use plugin) uses it to check what the address alone does not say.
     *
     * @return array<string, mixed>|null
     */
    public static function token(): ?array
    {
        return self::$token;
    }

    /**
     * The script that runs is one of the gate's own pages. Judged on the file, not on the address: behind a front
     * controller, `/__gate/anything` can be the application.
     */
    private static function isGatePage(): bool
    {
        $script = realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? ''));
        $pages = realpath(rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/') . rtrim(Paths::GATE_PREFIX, '/'));
        return $script !== false && $pages !== false && dirname($script) === $pages && in_array(basename($script), self::PAGES, true);
    }

    /** The request asks to be treated as another method (frameworks and WordPress's REST API accept that). */
    private static function overridesMethod(): bool
    {
        foreach (self::METHOD_OVERRIDE_HEADERS as $header) {
            if (($_SERVER['HTTP_' . strtoupper(str_replace('-', '_', $header))] ?? '') !== '') {
                return true;
            }
        }
        return isset($_GET['_method']) || isset($_POST['_method']);
    }

    public static function deny(string $path, int $status = 401): never
    {
        header('Cache-Control: no-store');
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        if ($status === 401 && ($method === 'GET' || $method === 'HEAD')) {
            header('Location: ' . Paths::GATE_PREFIX . 'login.php?next=' . str_replace('%2F', '/', rawurlencode($path)), true, 302);
        } else {
            http_response_code($status);
            header('Content-Type: text/plain; charset=utf-8');
            echo $status === 401 ? "Sign-in required.\n" : "Not allowed with this token.\n";
        }
        exit;
    }
}
