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
            self::postAgainFromHere($config);
            return;
        }
        // WordPress loading its own home page after an update, to roll back a plugin that breaks it (Loopbacks).
        if (isset($_GET['wp_scrape_key']) && (new Loopbacks($config))->allows($_SERVER)) {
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

    /**
     * A form another site posted (a service handing back an authorization) arrives without the browser's SameSite=Lax
     * cookies: the gate's, which the pass stands in for, but also, in Chrome, the application's own when they have no
     * SameSite attribute (WordPress's: Chrome treats them as Lax after 2 minutes). WordPress then asks to sign in and
     * the authorization is lost. So the pass answers with the same form, posted again at once from this site: that
     * request is same-site, the browser sends all its cookies, and the session lets it through.
     *
     * Only for a form (no file: a file cannot be posted again), only when the browser says the request comes from
     * another site (Sec-Fetch-Site; the second post says same-origin, so it cannot loop).
     */
    private static function postAgainFromHere(Config $config): void
    {
        $type = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? ''));
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || ($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '') !== 'cross-site' || $_FILES !== []
            || !(str_starts_with($type, 'application/x-www-form-urlencoded') || str_starts_with($type, 'multipart/form-data'))) {
            return;
        }
        $html = static fn (string $text): string => htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $fields = '';
        foreach (self::formFields($_POST) as [$name, $value]) {
            $fields .= '<input type="hidden" name="' . $html($name) . '" value="' . $html($value) . '">';
        }
        $continue = $html(I18n::forConfig($config)->t('Continue'));
        header('Cache-Control: no-store');
        header('Content-Type: text/html; charset=utf-8');
        header('X-Robots-Tag: noindex');
        echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>' . $continue . '</title></head>'
            . '<body><form method="post" action="' . $html((string) ($_SERVER['REQUEST_URI'] ?? '/')) . '">' . $fields
            . '<button type="submit">' . $continue . '</button></form><script>document.forms[0].submit();</script></body></html>';
        exit;
    }

    /**
     * Fields of a parsed form, names as the browser sends them (`a[b][]`).
     *
     * @param array<array-key, mixed> $values
     * @return list<array{0: string, 1: string}>
     */
    private static function formFields(array $values, string $prefix = ''): array
    {
        $fields = [];
        foreach ($values as $key => $value) {
            $name = $prefix === '' ? (string) $key : $prefix . '[' . $key . ']';
            if (is_array($value)) {
                array_push($fields, ...self::formFields($value, $name));
            } else {
                $fields[] = [$name, (string) $value];
            }
        }
        return $fields;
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
