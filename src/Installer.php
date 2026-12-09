<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Installs the gate on a document root:
 * - data directory (outside the document root): config.php, sessions/ (0711), ceremonies/, prepend.php;
 * - <docroot>/__gate/: the sign-in pages, and bootstrap.php (where the code and the data are);
 * - <docroot>/.htaccess: lock 1, first in the file, between markers (rewritten on every install);
 * - optionally <docroot>/.user.ini: lock 2 through auto_prepend_file, on hosts that honour it.
 */
final class Installer
{
    public const BEGIN = '# BEGIN backoffice-gate';
    public const END = '# END backoffice-gate';

    /** @var list<string> */
    private array $notes = [];

    public function __construct(private readonly string $codeDir)
    {
    }

    /**
     * @param array{docroot: string, data: string, origin: string, profile?: string, site_name?: ?string, prepend?: bool} $options
     * @return list<string> what was done
     */
    public function install(array $options): array
    {
        $docroot = realpath($options['docroot']) ?: throw new \InvalidArgumentException("no such directory: {$options['docroot']}");
        $origin = rtrim($options['origin'], '/');
        if (preg_match('#\Ahttps?://[a-z0-9.-]+(:\d+)?\z#i', $origin) !== 1) {
            throw new \InvalidArgumentException('origin: scheme and host only, e.g. https://cms.example.com');
        }
        $profile = $this->profile($options['profile'] ?? 'generic');

        $data = $this->dataDir($options['data'], $docroot);
        $configFile = "$data/config.php";
        $lang = $options['lang'] ?? null;
        if ($lang !== null && preg_match('/\A[a-z]{2}\z/', $lang) !== 1) {
            throw new \InvalidArgumentException('lang: a two-letter code, e.g. fr');
        }
        if (!is_file($configFile)) {
            $config = [
                'site_name' => $options['site_name'] ?? (string) parse_url($origin, PHP_URL_HOST),
                'origin' => $origin,
                'secret' => bin2hex(random_bytes(32)),
                'lang' => $lang ?? 'en',
                'profile' => $options['profile'] ?? 'generic',
                'protect' => $profile['protect'],
                'public' => $profile['public'],
            ];
            $this->writeConfig($configFile, $config);
            $this->notes[] = "settings: $configFile";
        } else {
            $config = require $configFile;
            $config = is_array($config) ? $config : [];
            $changes = ($lang !== null ? ['lang' => $lang] : []) + (isset($config['secret']) ? [] : ['secret' => bin2hex(random_bytes(32))]);
            if ($changes !== []) {
                $this->writeConfig($configFile, $changes + $config);
            }
            $this->notes[] = 'settings kept' . ($lang !== null ? ", language set to $lang" : '') . ": $configFile";
        }
        $config = Config::load($data);

        $this->writeFile("$data/prepend.php", $this->prependStub($data), 0644);
        $this->copyPages($docroot, $data);
        $prepend = !empty($options['prepend']) || str_contains((string) @file_get_contents("$docroot/.user.ini"), "\"$data/prepend.php\"");
        $this->writeFile("$data/install.json", json_encode(['docroot' => $docroot, 'profile' => $options['profile'] ?? 'generic',
            'prepend' => $prepend], JSON_UNESCAPED_SLASHES) . "\n", 0600);
        self::writeHtaccess($docroot, $config);
        $this->notes[] = ".htaccess: lock 1, first in $docroot/.htaccess";
        if (($options['profile'] ?? 'generic') === 'wordpress') {
            $this->installWordPress($docroot, $data);
        }
        if (!empty($options['prepend'])) {
            $this->writeFile("$docroot/.user.ini", "; backoffice-gate: lock 2 (bin/gate install --prepend)\nauto_prepend_file = \"$data/prepend.php\"\n", 0644);
            $this->notes[] = ".user.ini: lock 2 (auto_prepend_file) — check with a request that the host honours it";
        }
        return $this->notes;
    }

    /** The lock 1 block for a configuration (also used by tests and by the integrity check). */
    public static function htaccessBlock(Config $config, array $tokens = []): string
    {
        if (preg_match('#\A/[A-Za-z0-9._~/-]+\z#', $config->dataDir) !== 1) {
            throw new \InvalidArgumentException('data directory: an absolute path of letters, digits, . _ ~ / - only (it goes into Apache rules)');
        }
        $cookie = preg_quote($config->cookieName(), '/');
        $sessions = $config->sessionsDir();
        $passCookie = preg_quote($config->passCookieName(), '/');
        $passes = $config->passesDir();
        // WordPress loading its own home page after an update (Loopbacks): GET of /, from this server, with the two
        // parameters and nothing else, and a file named after the SHA-1 of the key.
        $loopbackRules = [];
        $loopbackExpressions = [];
        if ($config->get('profile') === 'wordpress') {
            $loopback = "%{QUERY_STRING} =~ /^wp_scrape_key=([a-f0-9]{32})&wp_scrape_nonce=[0-9]{1,20}\$/"
                . " && -f '{$config->loopbacksDir()}/' . sha1(\$1)";
            $loopbackRules = [
                '# WordPress checking its own home page after an update (wp_scrape_key, written by the must-use plugin for',
                '# 30 seconds): from this server, GET of the home page, with these two parameters only.',
                'RewriteCond %{REQUEST_METHOD} =GET',
                'RewriteCond %{REQUEST_URI} =/',
                // Apache expressions have no SERVER_ADDR: the two addresses are compared by a back-reference.
                'RewriteCond %{REMOTE_ADDR}#%{SERVER_ADDR} ^([^#]+)#\1$',
                "RewriteCond expr \"$loopback\"",
                'RewriteRule ^ - [E=GATE_OK:1]',
            ];
            // Without the address (expressions cannot read it): this section is for directories that drop the rules
            // above, and the home page is not one; the rules and lock 2 check the address.
            $loopbackExpressions[] = "!(%{REQUEST_METHOD} == 'GET' && %{REQUEST_URI} == '/' && $loopback)";
        }
        $protect = self::regex((array) $config->get('protect'));
        $public = self::regex((array) $config->get('public'));
        $tokenRules = [];
        $tokenExpressions = [];
        foreach ($tokens as $token) {
            $key = (string) $token['key'];
            if (preg_match('/\A[a-f0-9]{40}\z/', $key) !== 1 || !Users::isValidName($token['name'])
                || array_diff($token['methods'], Tokens::METHODS) !== []) {
                throw new \InvalidArgumentException('malformed token file: ' . $key);
            }
            array_push($tokenRules,
                "# Token \"{$token['name']}\" (bin/gate token:add): " . implode(',', $token['methods']) . ' on ' . implode(' ', $token['paths']),
                "RewriteCond expr \"req('" . Tokens::HEADER . "') =~ /^bgt_[A-Za-z0-9_-]{43}\$/ && sha1(req('" . Tokens::HEADER . "')) == '$key' && -f '{$config->tokensDir()}/$key'\"",
                'RewriteCond %{REQUEST_METHOD} ^(?:' . implode('|', $token['methods']) . ')$',
                'RewriteCond %{REQUEST_URI} ^' . self::regex($token['paths']) . '$',
                // Not when the request asks to be treated as another method (the token's methods are limited).
                ...array_map(fn (string $header): string => "RewriteCond %{HTTP:$header} ^$", Gate::METHOD_OVERRIDE_HEADERS),
            );
            $tokenRules[] = 'RewriteRule ^ - [E=GATE_OK:1]';
            $tokenExpressions[] = "!(req('" . Tokens::HEADER . "') =~ /^bgt_[A-Za-z0-9_-]{43}\$/ && sha1(req('" . Tokens::HEADER . "')) == '$key'"
                . " && -f '{$config->tokensDir()}/$key' && %{REQUEST_METHOD} =~ /^(?:" . implode('|', $token['methods']) . ')$/'
                . ' && %{REQUEST_URI} =~ m#^' . self::regex($token['paths']) . '$#'
                . implode('', array_map(fn (string $header): string => " && -z req('$header')", Gate::METHOD_OVERRIDE_HEADERS)) . ')';
        }
        // The same decision as the rules below, as one expression: no session, no token in its scope, not public, not
        // the gate's own pages, not a request already let through and sent on internally.
        $refused = implode(' && ', [
            '%{REQUEST_URI} !~ m#^/__gate/#',
            "%{REQUEST_URI} !~ m#^$public$#",
            "%{REQUEST_URI} =~ m#^$protect$#",
            "reqenv('REDIRECT_GATE_OK') != '1'",
            "!(%{HTTP_COOKIE} =~ /(?:^|;\\s*)$cookie=([a-f0-9]{64})(?:;|\$)/ && -f '$sessions/' . sha1(\$1))",
            "!(%{HTTP_COOKIE} =~ /(?:^|;\\s*)$passCookie=([a-f0-9]{64})(?:;|\$)/ && -f '$passes/' . sha1(\$1))",
            ...$loopbackExpressions,
            ...$tokenExpressions,
        ]);
        return implode("\n", [
            self::BEGIN,
            '# Written by bin/gate install and by the token:* commands: do not edit. Must stay first in this file.',
            '<Files ".user.ini">',
            '    Require all denied',
            '</Files>',
            '<IfModule mod_rewrite.c>',
            'RewriteEngine On',
            '# No address needs control characters; refused before any pattern below has to deal with them.',
            'RewriteCond %{REQUEST_URI} [[:cntrl:]]',
            'RewriteRule ^ - [F]',
            '# Valid session: a file named after the SHA-1 of the cookie exists. Sets GATE_OK and lets the rules below run.',
            "RewriteCond expr \"%{HTTP_COOKIE} =~ /(?:^|;\\s*)$cookie=([a-f0-9]{64})(?:;|\$)/ && -f '$sessions/' . sha1(\$1)\"",
            'RewriteRule ^ - [E=GATE_OK:1]',
            '# Valid pass (a few minutes opened from the back office, for a service that posts back from another site):',
            '# same test on its own cookie and directory.',
            "RewriteCond expr \"%{HTTP_COOKIE} =~ /(?:^|;\\s*)$passCookie=([a-f0-9]{64})(?:;|\$)/ && -f '$passes/' . sha1(\$1)\"",
            'RewriteRule ^ - [E=GATE_OK:1]',
            ...$loopbackRules,
            '# A request already let through and sent on internally by the application (front controller: index.php).',
            'RewriteCond %{ENV:REDIRECT_GATE_OK} =1',
            'RewriteRule ^ - [E=GATE_OK:1]',
            ...$tokenRules,
            '# Public paths (certificate renewal): files served as they are. Not handed on to the application: a missing',
            '# file there must not reach its front controller (index.php) without a session.',
            "RewriteCond %{REQUEST_URI} ^$public$",
            'RewriteRule ^ - [E=GATE_PUBLIC:1]',
            '# No session: protected paths go to the sign-in page.',
            'RewriteCond %{ENV:GATE_OK} !=1',
            'RewriteCond %{ENV:GATE_PUBLIC} !=1',
            'RewriteCond %{REQUEST_URI} !^/__gate/',
            "RewriteCond %{REQUEST_URI} ^$protect$",
            'RewriteRule ^ /__gate/login.php?next=%{REQUEST_URI} [R=302,L,QSD]',
            '# The same decision again, in a section: a directory whose own .htaccess has rewrite rules, or switches them',
            '# off, drops the rules above (Apache replaces them, it does not merge), not this section.',
            "<If \"$refused\">",
            '    RewriteEngine On',
            '    RewriteRule ^ /__gate/login.php?next=%{REQUEST_URI} [R=302,L,QSD]',
            '</If>',
            '</IfModule>',
            '# Responses to a session: the browser must ask again every time (304 when unchanged), so nothing seen during',
            '# a session can be reopened from its cache after signing out. Applications that set their own header keep it.',
            '<IfModule mod_headers.c>',
            "    Header setifempty Cache-Control \"private, no-cache\" \"expr=-n reqenv('GATE_OK') || -n reqenv('REDIRECT_GATE_OK')\"",
            '</IfModule>',
            '# Without mod_rewrite the gate cannot check sessions: refuse everything rather than open everything.',
            '<IfModule !mod_rewrite.c>',
            '    Require all denied',
            '</IfModule>',
            self::END,
        ]) . "\n";
    }

    /** Puts the block first in the .htaccess, replacing a previous one, keeping everything else. */
    public static function withBlock(string $htaccess, string $block): string
    {
        $pattern = '/' . preg_quote(self::BEGIN, '/') . '.*?' . preg_quote(self::END, '/') . '\n?/s';
        $rest = ltrim(preg_replace($pattern, '', $htaccess) ?? $htaccess, "\n");
        return $block . ($rest !== '' ? "\n" . $rest : '');
    }

    /** @param list<string> $patterns */
    private static function regex(array $patterns): string
    {
        foreach ($patterns as $pattern) {
            Paths::assertPattern($pattern);
        }
        $parts = array_map(fn ($p) => str_replace('\*', '.*', preg_quote($p)), $patterns);
        return $parts === [] ? '(?!)' : '(?:' . implode('|', $parts) . ')';
    }

    /** @return array{protect: list<string>, public: list<string>} */
    private function profile(string $name): array
    {
        if (preg_match('/\A[a-z0-9-]+\z/', $name) !== 1 || !is_file("{$this->codeDir}/profiles/$name/profile.php")) {
            throw new \InvalidArgumentException("unknown profile: $name");
        }
        return require "{$this->codeDir}/profiles/$name/profile.php";
    }

    private function dataDir(string $path, string $docroot): string
    {
        if (!is_dir($path) && !mkdir($path, 0711, true)) {
            throw new \RuntimeException("cannot create $path");
        }
        $data = realpath($path);
        if (str_starts_with($data . '/', $docroot . '/')) {
            throw new \InvalidArgumentException('the data directory must be outside the document root');
        }
        chmod($data, 0711);
        foreach (['sessions' => 0711, 'passes' => 0711, 'loopbacks' => 0711, 'tokens' => 0711, 'ceremonies' => 0700] as $dir => $mode) {
            if (!is_dir("$data/$dir")) {
                mkdir("$data/$dir", $mode);
            }
            chmod("$data/$dir", $mode);
        }
        return $data;
    }

    private function prependStub(string $data): string
    {
        $code = var_export($this->codeDir, true);
        $dataExport = var_export($data, true);
        return <<<PHP
            <?php
            // backoffice-gate, locks 2 and 3: loaded by auto_prepend_file, by a line at the top of wp-config.php or by
            // the WordPress must-use plugin. Written by bin/gate install.
            defined('GATE_DATA') || define('GATE_DATA', $dataExport);
            require_once $code . '/src/autoload-core.php';
            \\BackofficeGate\\Gate::enforce(GATE_DATA);

            PHP;
    }

    private function copyPages(string $docroot, string $data): void
    {
        $target = "$docroot/__gate";
        if (!is_dir($target)) {
            mkdir($target, 0755);
        }
        foreach (['.htaccess', 'api.php', 'enroll.php', 'gate.css', 'gate.js', 'login.php'] as $file) {
            copy("{$this->codeDir}/public/__gate/$file", "$target/$file");
            chmod("$target/$file", 0644);
        }
        $code = var_export($this->codeDir, true);
        $dataExport = var_export($data, true);
        $this->writeFile("$target/bootstrap.php", <<<PHP
            <?php
            // Written by bin/gate install: where the gate's code and data are. Not reachable over HTTP (__gate/.htaccess).
            defined('GATE_DATA') || define('GATE_DATA', $dataExport);
            require_once $code . '/vendor/autoload.php';

            PHP, 0644);
        $this->notes[] = "sign-in pages: $target/";
    }

    /** @param array<string, mixed> $config */
    private function writeConfig(string $file, array $config): void
    {
        $this->writeFile($file, "<?php\n\n// backoffice-gate settings (bin/gate install). See docs/architecture.md.\nreturn "
            . var_export($config, true) . ";\n", 0600);
    }

    /** Text the wp-config.php line carries; the must-use plugin looks for it. */
    public const WP_CONFIG_MARK = 'backoffice-gate: lock 2';

    /**
     * WordPress profile: one line at the top of wp-config.php (lock 2), WP_CACHE false, DISABLE_WP_CRON true, and the
     * must-use plugin's loader (lock 3). A copy of the original wp-config.php goes to the data directory, never next to
     * it (the web root would serve it).
     */
    private function installWordPress(string $docroot, string $data): void
    {
        $wpConfig = is_file("$docroot/wp-config.php") ? "$docroot/wp-config.php"
            : (is_file(dirname($docroot) . '/wp-config.php') ? dirname($docroot) . '/wp-config.php'
            : throw new \InvalidArgumentException("no wp-config.php in $docroot or above it"));
        $original = (string) file_get_contents($wpConfig);
        if (!is_file("$data/wp-config.php.before-gate")) {
            $this->writeFile("$data/wp-config.php.before-gate", $original, 0600);
        }
        $updated = self::wpConfigWithGate($original, "$data/prepend.php");
        if ($updated !== $original) {
            $tmp = "$data/wp-config.php.gate-tmp";
            $this->writeFile($tmp, $updated, 0600);
            exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($tmp) . ' 2>&1', $output, $status);
            unlink($tmp);
            if ($status !== 0) {
                throw new \RuntimeException("wp-config.php would not be valid PHP after the change; left as it was:\n" . implode("\n", $output));
            }
            // Written beside it then renamed: an interrupted write must not leave half a wp-config.php.
            $mode = fileperms($wpConfig) & 0777;
            $beside = "$wpConfig.gate-tmp";
            $umask = umask(0077);
            $written = file_put_contents($beside, $updated) !== false && chmod($beside, $mode) && rename($beside, $wpConfig);
            umask($umask);
            if (!$written) {
                @unlink($beside);
                throw new \RuntimeException("cannot write $wpConfig");
            }
        }
        $this->notes[] = "wp-config.php: lock 2 line first, WP_CACHE false, DISABLE_WP_CRON true ($wpConfig; original copy in $data)";

        $muPlugins = "$docroot/wp-content/mu-plugins";
        if (!is_dir($muPlugins) && !mkdir($muPlugins, 0755, true)) {
            throw new \RuntimeException("cannot create $muPlugins");
        }
        $dataExport = var_export($data, true);
        $code = var_export($this->codeDir, true);
        $this->writeFile("$muPlugins/backoffice-gate.php", <<<PHP
            <?php
            /*
             * Plugin Name: backoffice-gate
             * Description: Lock 3 of backoffice-gate: no request without a session reaches WordPress's plugins. Also keeps the .htaccess block and the page cache in check. Written by bin/gate install.
             */
            defined('GATE_DATA') || define('GATE_DATA', $dataExport);
            require_once $code . '/src/autoload-core.php';
            require_once $code . '/profiles/wordpress/mu-plugin/backoffice-gate.php';

            PHP, 0644);
        $this->notes[] = "must-use plugin: $muPlugins/backoffice-gate.php (lock 3)";
        $this->notes[] = "host cron, every 5 minutes: php $docroot/wp-cron.php   (WordPress's own cron goes through HTTP, which the gate refuses)";
    }

    /** wp-config.php with the gate's line first and the two constants set; unchanged when already so. */
    public static function wpConfigWithGate(string $content, string $prepend): string
    {
        if (!str_starts_with($content, '<?php')) {
            throw new \InvalidArgumentException('wp-config.php does not start with <?php');
        }
        $line = 'require_once ' . var_export($prepend, true) . '; // ' . self::WP_CONFIG_MARK . ' (bin/gate install): keep it first';
        $lines = preg_split('/\R/', $content);
        $lines = array_values(array_filter($lines, fn (string $l): bool => !str_contains($l, self::WP_CONFIG_MARK)));
        $body = implode("\n", array_slice($lines, 1));
        foreach (['WP_CACHE' => 'false', 'DISABLE_WP_CRON' => 'true'] as $constant => $value) {
            $define = "define( '$constant', $value ); // backoffice-gate (bin/gate install)";
            $pattern = '/^[ \t]*define\(\s*[\'"]' . $constant . '[\'"]\s*,[^;]*\);[^\n]*$/m';
            $body = preg_match($pattern, $body) === 1 ? preg_replace($pattern, $define, $body, 1) : $define . "\n" . $body;
        }
        return rtrim($lines[0]) . "\n" . $line . "\n" . $body;
    }

    /** Rewrites the lock 1 block of an installed site (after a token change), from <data>/install.json. */
    public static function refreshHtaccess(Config $config): void
    {
        $state = json_decode((string) @file_get_contents("{$config->dataDir}/install.json"), true);
        $docroot = is_array($state) && is_string($state['docroot'] ?? null) ? $state['docroot'] : null;
        if ($docroot === null || !is_dir($docroot)) {
            throw new \RuntimeException("{$config->dataDir}/install.json missing or stale: run bin/gate install again");
        }
        self::writeHtaccess($docroot, $config);
    }

    private static function writeHtaccess(string $docroot, Config $config): void
    {
        $file = "$docroot/.htaccess";
        $current = is_file($file) ? (string) file_get_contents($file) : '';
        $content = self::withBlock($current, self::htaccessBlock($config, (new Tokens($config))->all()));
        $tmp = "$file.gate-tmp";
        if (file_put_contents($tmp, $content) === false || !chmod($tmp, 0644) || !rename($tmp, $file)) {
            throw new \RuntimeException("cannot write $file");
        }
    }

    private function writeFile(string $file, string $content, int $mode): void
    {
        $tmp = $file . '.' . bin2hex(random_bytes(4)) . '.tmp';
        if (file_put_contents($tmp, $content) === false) {
            throw new \RuntimeException("cannot write $file");
        }
        chmod($tmp, $mode);
        rename($tmp, $file);
    }
}
