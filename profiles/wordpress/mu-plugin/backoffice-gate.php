<?php

/**
 * backoffice-gate for WordPress, loaded by wp-content/mu-plugins/backoffice-gate.php (written by bin/gate install
 * --profile=wordpress). WordPress loads must-use plugins before regular plugins and the theme, and they cannot be
 * deactivated from the admin.
 *
 * - Lock 3: refuses the request without a session or a token in scope, before any regular plugin's code runs.
 * - Keeps the .htaccess block (lock 1) first: restores it when it is missing or no longer first.
 * - Keeps the page cache off: renames wp-content/advanced-cache.php (no code written, reversible).
 * - Reports the gate's state in Site Health and with `wp gate status`.
 * - Signing out of WordPress also signs out of the gate.
 *
 * Uses the gate's own classes only (src/autoload-core.php): no third-party library is loaded inside WordPress.
 */

declare(strict_types=1);

namespace BackofficeGate\WordPress;

use BackofficeGate\Config;
use BackofficeGate\Gate;
use BackofficeGate\Http;
use BackofficeGate\I18n;
use BackofficeGate\Installer;
use BackofficeGate\Log;
use BackofficeGate\Loopbacks;
use BackofficeGate\Passes;
use BackofficeGate\Paths;
use BackofficeGate\Sessions;

if (!defined('ABSPATH') || !defined('GATE_DATA')) {
    return;
}

final class Plugin
{
    public static function boot(): void
    {
        Gate::enforce(GATE_DATA);   // lock 3; returns at once when lock 2 already ran, and on the command line
        self::keepTokenInScope();

        $config = Config::load(GATE_DATA);
        self::guardPageCache($config);
        self::guardHtaccess($config);

        add_action('wp_logout', static fn () => self::signOut($config));
        add_action('admin_post_backoffice_gate_pass', static fn () => self::passAction($config));
        add_action('admin_bar_menu', static fn (\WP_Admin_Bar $bar) => self::passMenu($bar, $config), 90);
        add_action('admin_notices', static fn () => self::passNotice($config));
        // After an update, WordPress loads its own home page to roll back a plugin that breaks it: the key and nonce
        // it keeps for 30 seconds are written for the gate too, which then lets that one request through (Loopbacks).
        add_action('setted_transient', static function ($transient, $value, $expiration) use ($config): void {
            if (is_string($transient) && str_starts_with($transient, 'scrape_key_') && (is_string($value) || is_int($value))) {
                (new Loopbacks($config))->open(substr($transient, 11), (string) $value, (int) $expiration);
            }
        }, 10, 3);
        add_action('deleted_transient', static function ($transient) use ($config): void {
            if (is_string($transient) && str_starts_with($transient, 'scrape_key_')) {
                (new Loopbacks($config))->close(substr($transient, 11));
            }
        });
        add_filter('site_status_tests', static function (array $tests) use ($config): array {
            $tests['direct']['backoffice_gate'] = [
                'label' => 'backoffice-gate',
                'test' => static fn () => self::siteHealthResult($config),
            ];
            return $tests;
        });
        if (defined('WP_CLI') && WP_CLI) {
            \WP_CLI::add_command('gate status', static function () use ($config): void {
                $failed = 0;
                foreach (self::checks($config) as [$label, $ok, $detail]) {
                    \WP_CLI::log(sprintf('%-4s %s%s', $ok ? 'ok' : 'FAIL', $label, $detail !== '' && !$ok ? " ($detail)" : ''));
                    $failed += $ok ? 0 : 1;
                }
                $failed === 0 ? \WP_CLI::success('the gate is in place') : \WP_CLI::error("$failed check(s) failed");
            });
        }
    }

    /**
     * WordPress takes the REST route from the `rest_route` parameter before the address: with a token limited to
     * `/wp-json/mcp/*`, `/wp-json/mcp/x?rest_route=/wp/v2/users` would be the users. The route named there must be in
     * the token's paths too.
     */
    private static function keepTokenInScope(): void
    {
        $token = Gate::token();
        $route = $_GET['rest_route'] ?? $_POST['rest_route'] ?? null;
        if ($token === null || $route === null) {
            return;
        }
        $prefix = function_exists('rest_get_url_prefix') ? trim((string) rest_get_url_prefix(), '/') : 'wp-json';
        $path = is_string($route) ? "/$prefix/" . ltrim($route, '/') : null;
        if ($path === null || preg_match('#[\x00-\x1f\x7f]|(?:^|/)\.\.?(?:/|$)#', $path) === 1
            || !Paths::matchesAny((array) ($token['paths'] ?? []), $path)) {
            (new Log(Config::load(GATE_DATA)))->write('token-out-of-scope', (string) ($token['name'] ?? '-'), Http::clientIp());
            Gate::deny('/', 403);
        }
    }

    /**
     * @return list<array{0: string, 1: bool, 2: string}> label, passed, detail
     */
    public static function checks(Config $config): array
    {
        $htaccess = (string) @file_get_contents(self::docroot($config) . '/.htaccess');
        $wpConfig = self::wpConfigFile();
        $cache = WP_CONTENT_DIR . '/advanced-cache.php';
        $t = self::i18n();
        return [
            [$t->t('.htaccess block first (lock 1)'), str_starts_with($htaccess, Installer::BEGIN) && str_contains($htaccess, Installer::END), ''],
            [$t->t('wp-config.php loads the gate first (lock 2)'), $wpConfig !== null && self::wpConfigHasLine((string) file_get_contents($wpConfig)),
                $wpConfig ?? $t->t('wp-config.php not found')],
            [$t->t('must-use plugin (lock 3)'), true, ''],
            [$t->t('no page cache: WP_CACHE false'), !(defined('WP_CACHE') && WP_CACHE), ''],
            [$t->t('no page cache: no advanced-cache.php'), !is_file($cache), ''],
            [$t->t('WordPress cron run by the host (DISABLE_WP_CRON)'), defined('DISABLE_WP_CRON') && DISABLE_WP_CRON,
                $t->t('wp-cron.php called over HTTP is refused by the gate')],
        ];
    }

    public static function wpConfigHasLine(string $content): bool
    {
        // First statement after the opening tag: nothing of WordPress may run before it.
        return preg_match('/\A<\?php\s*\n[^\n]*' . preg_quote(Installer::WP_CONFIG_MARK, '/') . '/', $content) === 1;
    }

    /** A page cache plugin's drop-in would run before lock 3 and could serve pages to a static export: set it aside. */
    private static function guardPageCache(Config $config): void
    {
        $file = WP_CONTENT_DIR . '/advanced-cache.php';
        if (is_file($file) && @rename($file, "$file.disabled-by-gate")) {
            (new Log($config))->write('page-cache-disabled');
        }
    }

    /** Puts the block back first when a plugin or WordPress itself rewrote the .htaccess without it. */
    private static function guardHtaccess(Config $config): void
    {
        $file = self::docroot($config) . '/.htaccess';
        $content = (string) @file_get_contents($file);
        if (str_starts_with($content, Installer::BEGIN) && str_contains($content, Installer::END)) {
            return;
        }
        try {
            Installer::refreshHtaccess($config);
            (new Log($config))->write('htaccess-block-restored');
        } catch (\Throwable $e) {
            (new Log($config))->write('htaccess-block-not-restored');
        }
    }

    private static function signOut(Config $config): void
    {
        $sessions = new Sessions($config);
        $session = $sessions->get($_COOKIE[$config->cookieName()] ?? null);
        if ($session !== null) {
            (new Passes($config, $sessions))->close($session['key']);
            $sessions->destroy($_COOKIE[$config->cookieName()]);
            (new Log($config))->write('logout', $session['user'], Http::clientIp());
        }
        Http::clearSessionCookie($config);
    }

    /*
     * The pass (src/Passes.php): « Connect a service » in the admin bar opens the gate for a few minutes to requests
     * from other sites, for the person who clicks only. A plugin that connects to Google, Dropbox… gets its
     * authorization back (the service's page posts it to the admin, without the session cookie, which is SameSite=Lax).
     * Administrators only, with a gate session (not a token), behind a WordPress nonce.
     */

    /** The open pass of this browser's session, if any. */
    private static function currentPass(Config $config): ?array
    {
        $sessions = new Sessions($config);
        $session = $sessions->get($_COOKIE[$config->cookieName()] ?? null);
        $passes = new Passes($config, $sessions);
        return $session !== null ? $passes->ofSession($session['key']) : $passes->get($_COOKIE[$config->passCookieName()] ?? null);
    }

    private static function passAllowed(Config $config): bool
    {
        return function_exists('current_user_can') && current_user_can('manage_options')
            && (new Sessions($config))->get($_COOKIE[$config->cookieName()] ?? null) !== null;
    }

    private static function passUrl(string $do): string
    {
        $back = esc_url_raw(wp_unslash((string) ($_SERVER['REQUEST_URI'] ?? '')));
        return wp_nonce_url(add_query_arg(['action' => 'backoffice_gate_pass', 'do' => $do, '_wp_http_referer' => rawurlencode($back)],
            admin_url('admin-post.php')), 'backoffice_gate_pass');
    }

    private static function passAction(Config $config): never
    {
        $t = self::i18n();
        if (!current_user_can('manage_options')) {
            wp_die(esc_html($t->t('Only an administrator can connect a service.')), '', ['response' => 403]);
        }
        check_admin_referer('backoffice_gate_pass');
        $sessions = new Sessions($config);
        $cookie = $_COOKIE[$config->cookieName()] ?? null;
        $session = $sessions->get($cookie);
        if ($session === null) {
            wp_die(esc_html($t->t('Sign in through the gate first (a token cannot open a pass).')), '', ['response' => 403]);
        }
        $passes = new Passes($config, $sessions);
        if (($_GET['do'] ?? '') === 'close') {
            $passes->close($session['key']);
            Http::clearPassCookie($config);
            (new Log($config))->write('pass-closed', $session['user'], Http::clientIp());
            $done = 'closed';
        } else {
            $pass = $passes->open($cookie);
            Http::setPassCookie($config, $pass['id'], $pass['expires']);
            (new Log($config))->write('pass-opened', $session['user'], Http::clientIp());
            $done = 'opened';
        }
        wp_safe_redirect(add_query_arg('gate-pass', $done, wp_get_referer() ?: admin_url()));
        exit;
    }

    private static function passMenu(\WP_Admin_Bar $bar, Config $config): void
    {
        if (!self::passAllowed($config)) {
            return;
        }
        $t = self::i18n();
        $pass = self::currentPass($config);
        $help = $t->t('For a plugin that connects to an outside service (Google Drive, Dropbox, a Google mail account…): the service sends its authorization back from its own site, which the gate refuses. Opens the gate to that for :n minutes, for you only.',
            [':n' => (int) ceil((int) $config->get('pass_duration') / 60)]);
        if ($pass === null) {
            $bar->add_node(['id' => 'backoffice-gate-pass', 'title' => esc_html($t->t('Connect a service')),
                'href' => self::passUrl('open'), 'meta' => ['title' => $help]]);
            return;
        }
        $left = max(1, (int) ceil(($pass['expires'] - time()) / 60));
        $bar->add_node(['id' => 'backoffice-gate-pass', 'title' => esc_html($t->t('Service connection open: :n min', [':n' => $left])),
            'href' => false, 'meta' => ['title' => $help]]);
        $bar->add_node(['parent' => 'backoffice-gate-pass', 'id' => 'backoffice-gate-pass-close',
            'title' => esc_html($t->t('Close now')), 'href' => self::passUrl('close')]);
    }

    private static function passNotice(Config $config): void
    {
        if (!self::passAllowed($config)) {
            return;
        }
        $t = self::i18n();
        $pass = self::currentPass($config);
        if ($pass !== null) {
            $text = $t->t('Service connection open until :time: start the connection from the plugin now (« Authenticate », « Connect »…). It closes by itself.',
                [':time' => wp_date('H:i', $pass['expires'])]);
            printf('<div class="notice notice-warning"><p>%s <a href="%s">%s</a></p></div>', esc_html($text),
                esc_url(self::passUrl('close')), esc_html($t->t('Close now')));
        } elseif (($_GET['gate-pass'] ?? '') === 'closed') {
            printf('<div class="notice notice-success is-dismissible"><p>%s</p></div>', esc_html($t->t('Service connection closed.')));
        }
    }

    /** @return array<string, mixed> */
    private static function siteHealthResult(Config $config): array
    {
        $t = self::i18n();
        $failed = array_filter(self::checks($config), static fn (array $check): bool => !$check[1]);
        $items = '';
        foreach (self::checks($config) as [$label, $ok, $detail]) {
            $items .= '<li>' . ($ok ? '✓ ' : '✗ ') . esc_html($label) . ($detail !== '' && !$ok ? ' — ' . esc_html($detail) : '') . '</li>';
        }
        return [
            'label' => $failed === [] ? $t->t('The back office is behind backoffice-gate') : $t->t('backoffice-gate: some protections are missing'),
            'status' => $failed === [] ? 'good' : 'critical',
            'badge' => ['label' => $t->t('Security'), 'color' => $failed === [] ? 'blue' : 'red'],
            'description' => "<ul>$items</ul><p>" . esc_html($t->t('WordPress may report that no page cache is detected: that is on purpose. On a back office, a page cache would run before the gate\'s protection inside WordPress and could serve stale pages to the static export. Do not install a page cache plugin; an object cache (Redis) is fine.')) . '</p>',
            'actions' => $failed === [] ? '' : '<p>' . strtr(esc_html($t->t('Run :command again on the server.')), [':command' => '<code>bin/gate install --profile=wordpress</code>']) . '</p>',
            'test' => 'backoffice_gate',
        ];
    }

    /** WordPress's language, else English. */
    private static function i18n(): I18n
    {
        return new I18n(function_exists('get_locale') ? strtolower(substr((string) get_locale(), 0, 2)) : 'en');
    }

    private static function docroot(Config $config): string
    {
        $state = json_decode((string) @file_get_contents("{$config->dataDir}/install.json"), true);
        return is_array($state) && is_string($state['docroot'] ?? null) ? $state['docroot'] : rtrim(ABSPATH, '/');
    }

    private static function wpConfigFile(): ?string
    {
        foreach ([ABSPATH . 'wp-config.php', dirname(ABSPATH) . '/wp-config.php'] as $file) {
            if (is_file($file)) {
                return $file;
            }
        }
        return null;
    }
}

Plugin::boot();
