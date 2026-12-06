<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * What can drift on an installed site, checked by `bin/gate cron` (every few minutes) and `bin/gate doctor`:
 * - the lock 1 block: present, first in the .htaccess, identical to what the settings and tokens give;
 * - WordPress profile: the wp-config.php line first, WP_CACHE not true, no advanced-cache.php (page cache).
 * The block and the page cache are repaired; wp-config.php is only reported (`bin/gate install` rewrites it).
 */
final class Integrity
{
    public function __construct(private readonly Config $config)
    {
    }

    /** @return array{docroot: string, profile: string} */
    public function state(): array
    {
        $state = json_decode((string) @file_get_contents("{$this->config->dataDir}/install.json"), true);
        if (!is_array($state) || !is_string($state['docroot'] ?? null) || !is_dir($state['docroot'])) {
            throw new \RuntimeException("{$this->config->dataDir}/install.json missing or stale: run bin/gate install again");
        }
        return ['docroot' => $state['docroot'], 'profile' => is_string($state['profile'] ?? null) ? $state['profile'] : 'generic'];
    }

    /** 'ok', 'missing', 'not first' or 'changed'. */
    public function blockState(): string
    {
        $content = (string) @file_get_contents($this->state()['docroot'] . '/.htaccess');
        $start = strpos($content, Installer::BEGIN);
        $end = strpos($content, Installer::END);
        if ($start === false || $end === false || $end < $start) {
            return 'missing';
        }
        $current = substr($content, $start, $end - $start + strlen(Installer::END)) . "\n";
        if ($current !== Installer::htaccessBlock($this->config, (new Tokens($this->config))->all())) {
            return 'changed';
        }
        return $start === 0 ? 'ok' : 'not first';
    }

    /**
     * Checks, repairs what it may, and says what it found.
     * @return list<array{0: string, 1: bool, 2: string}> label, ok (after repair), what happened
     */
    public function run(bool $repair): array
    {
        $log = new Log($this->config);
        $results = [];

        $block = $this->blockState();
        if ($block !== 'ok' && $repair) {
            Installer::refreshHtaccess($this->config);
            $log->write('htaccess-block-restored');
            $results[] = ['.htaccess block (lock 1)', $this->blockState() === 'ok', "was $block: restored"];
        } else {
            $results[] = ['.htaccess block (lock 1)', $block === 'ok', $block === 'ok' ? '' : $block];
        }

        $state = $this->state();
        if ($state['profile'] === 'wordpress') {
            $wpConfig = self::wpConfigFile($state['docroot']);
            $content = $wpConfig !== null ? (string) file_get_contents($wpConfig) : '';
            $lineOk = preg_match('/\A<\?php\s*\n[^\n]*' . preg_quote(Installer::WP_CONFIG_MARK, '/') . '/', $content) === 1;
            $results[] = ['wp-config.php line first (lock 2)', $lineOk, $lineOk ? '' : 'run bin/gate install --profile=wordpress again'];
            $cacheOn = preg_match('/^[ \t]*define\(\s*[\'"]WP_CACHE[\'"]\s*,\s*true\s*\)/mi', $content) === 1;
            $results[] = ['WP_CACHE not true', !$cacheOn, $cacheOn ? 'a cache plugin turned it on: run bin/gate install --profile=wordpress again' : ''];
            $dropIn = $state['docroot'] . '/wp-content/advanced-cache.php';
            if (is_file($dropIn) && $repair && @rename($dropIn, "$dropIn.disabled-by-gate")) {
                $log->write('page-cache-disabled');
                $results[] = ['no advanced-cache.php (page cache)', true, 'was there: renamed .disabled-by-gate'];
            } else {
                $results[] = ['no advanced-cache.php (page cache)', !is_file($dropIn), is_file($dropIn) ? 'present' : ''];
            }
        }
        return $results;
    }

    public static function wpConfigFile(string $docroot): ?string
    {
        foreach (["$docroot/wp-config.php", dirname($docroot) . '/wp-config.php'] as $file) {
            if (is_file($file)) {
                return $file;
            }
        }
        return null;
    }
}
