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
use BackofficeGate\Installer;
use BackofficeGate\Log;
use BackofficeGate\Sessions;

if (!defined('ABSPATH') || !defined('GATE_DATA')) {
    return;
}

final class Plugin
{
    public static function boot(): void
    {
        Gate::enforce(GATE_DATA);   // lock 3; returns at once when lock 2 already ran, and on the command line

        $config = Config::load(GATE_DATA);
        self::guardPageCache($config);
        self::guardHtaccess($config);

        add_action('wp_logout', static fn () => self::signOut($config));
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
     * @return list<array{0: string, 1: bool, 2: string}> label, passed, detail
     */
    public static function checks(Config $config): array
    {
        $htaccess = (string) @file_get_contents(self::docroot($config) . '/.htaccess');
        $wpConfig = self::wpConfigFile();
        $cache = WP_CONTENT_DIR . '/advanced-cache.php';
        return [
            ['.htaccess block first (lock 1)', str_starts_with($htaccess, Installer::BEGIN) && str_contains($htaccess, Installer::END), ''],
            ['wp-config.php loads the gate first (lock 2)', $wpConfig !== null && self::wpConfigHasLine((string) file_get_contents($wpConfig)),
                $wpConfig ?? 'wp-config.php not found'],
            ['must-use plugin (lock 3)', true, ''],
            ['no page cache: WP_CACHE false', !(defined('WP_CACHE') && WP_CACHE), ''],
            ['no page cache: no advanced-cache.php', !is_file($cache), ''],
            ['WordPress cron run by the host (DISABLE_WP_CRON)', defined('DISABLE_WP_CRON') && DISABLE_WP_CRON,
                'wp-cron.php called over HTTP is refused by the gate'],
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
            $sessions->destroy($_COOKIE[$config->cookieName()]);
            (new Log($config))->write('logout', $session['user'], Http::clientIp());
        }
        Http::clearSessionCookie($config);
    }

    /** @return array<string, mixed> */
    private static function siteHealthResult(Config $config): array
    {
        $failed = array_filter(self::checks($config), static fn (array $check): bool => !$check[1]);
        $items = '';
        foreach (self::checks($config) as [$label, $ok, $detail]) {
            $items .= '<li>' . ($ok ? '✓ ' : '✗ ') . esc_html($label) . ($detail !== '' && !$ok ? ' — ' . esc_html($detail) : '') . '</li>';
        }
        return [
            'label' => $failed === [] ? 'The back office is behind backoffice-gate' : 'backoffice-gate: some protections are missing',
            'status' => $failed === [] ? 'good' : 'critical',
            'badge' => ['label' => 'Security', 'color' => $failed === [] ? 'blue' : 'red'],
            'description' => "<ul>$items</ul>",
            'actions' => $failed === [] ? '' : '<p>Run <code>bin/gate install --profile=wordpress</code> again on the server.</p>',
            'test' => 'backoffice_gate',
        ];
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
