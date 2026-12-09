<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Loopbacks: WordPress asking its own home page whether an update broke it.
 *
 * After a background update of a plugin or a theme, WordPress loads its home page from the server itself, with
 * `?wp_scrape_key=<key>&wp_scrape_nonce=<nonce>`, and rolls the update back when the page reports a fatal error. That
 * request has no browser and no session: the gate sent it to the sign-in page, so WordPress never saw an error and a
 * broken plugin stayed. WordPress first keeps the pair as a transient for 30 seconds (`scrape_key_<key>` = nonce); the
 * must-use plugin writes the same pair here at that moment, and the gate lets through, during those seconds only, the
 * one request that carries it: GET of the home page, from the server's own address, with these two parameters and
 * nothing else. WordPress then checks the pair itself.
 *
 * Stored like sessions: one file per key in <data>/loopbacks/ (0711), named after the SHA-1 of the key, which Apache
 * computes (lock 1); PHP also checks the nonce and the expiry (locks 2 and 3), and `bin/gate cron` deletes the expired.
 * The key is not secret enough on its own (after an update it is the MD5 of the time the update started): the address,
 * the nonce and the 30 seconds are what make it hard to reuse.
 */
final class Loopbacks
{
    /** The only query string let through, in the order WordPress writes it (add_query_arg). */
    public const QUERY = '/\Awp_scrape_key=([a-f0-9]{32})&wp_scrape_nonce=([0-9]{1,20})\z/';

    /** Never longer than this, whatever the transient says (WordPress uses 30 seconds). */
    private const MAX_SECONDS = 60;

    public function __construct(private readonly Config $config)
    {
    }

    /** WordPress set the transient `scrape_key_<key>` to <nonce> for <seconds>. */
    public function open(string $key, string $nonce, int $seconds): bool
    {
        if (preg_match('/\A[a-f0-9]{32}\z/', $key) !== 1 || preg_match('/\A[0-9]{1,20}\z/', $nonce) !== 1) {
            return false;
        }
        $dir = $this->config->loopbacksDir();
        if (!is_dir($dir) && !@mkdir($dir, 0711) && !is_dir($dir)) {
            return false;
        }
        $seconds = $seconds > 0 ? min($seconds, self::MAX_SECONDS) : self::MAX_SECONDS;
        $file = $this->file(sha1($key));
        $data = ['nonce' => hash('sha256', $nonce), 'expires' => time() + $seconds];
        if (@file_put_contents($file, json_encode($data), LOCK_EX) === false) {
            return false;
        }
        @chmod($file, 0600);
        return true;
    }

    /** WordPress deleted the transient. */
    public function close(string $key): void
    {
        if (preg_match('/\A[a-f0-9]{32}\z/', $key) === 1) {
            @unlink($this->file(sha1($key)));
        }
    }

    /**
     * The request is WordPress checking itself: GET of the home page, from the server's own address, with a key and
     * nonce that WordPress wrote less than a minute ago.
     *
     * @param array<string, mixed> $server $_SERVER
     */
    public function allows(array $server): bool
    {
        $remote = (string) ($server['REMOTE_ADDR'] ?? '');
        if (($server['REQUEST_METHOD'] ?? '') !== 'GET' || $remote === '' || $remote !== (string) ($server['SERVER_ADDR'] ?? '')
            || (string) parse_url((string) ($server['REQUEST_URI'] ?? ''), PHP_URL_PATH) !== '/'
            || preg_match(self::QUERY, (string) ($server['QUERY_STRING'] ?? ''), $m) !== 1) {
            return false;
        }
        $check = $this->read(sha1($m[1]));
        return $check !== null && hash_equals($check['nonce'], hash('sha256', $m[2]));
    }

    /** Deletes the expired (run by cron: Apache cannot read a file's age). Returns how many are left. */
    public function cleanup(): int
    {
        $left = 0;
        foreach (@scandir($this->config->loopbacksDir()) ?: [] as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            if (preg_match('/\A[a-f0-9]{40}\z/', $name) !== 1) {
                @unlink($this->file($name));
            } elseif ($this->read($name) !== null) {
                $left++;
            }
        }
        return $left;
    }

    /** @return array{nonce: string, expires: int}|null */
    private function read(string $name): ?array
    {
        $raw = @file_get_contents($this->file($name));
        if ($raw === false) {
            return null;
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || !is_string($data['nonce'] ?? null) || !is_int($data['expires'] ?? null)
            || $data['expires'] <= time() || $data['expires'] > time() + self::MAX_SECONDS) {
            @unlink($this->file($name));
            return null;
        }
        return ['nonce' => $data['nonce'], 'expires' => $data['expires']];
    }

    private function file(string $name): string
    {
        return $this->config->loopbacksDir() . '/' . $name;
    }
}
