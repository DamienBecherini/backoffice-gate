<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Passes: a short second session cookie that the browser also sends when the request comes from another site.
 *
 * The session cookie is `SameSite=Lax`: a form another site posts to the back office arrives without it, and the gate
 * sends it to the sign-in page. That is what a service does when it hands back an authorization (WPvivid's Google
 * Drive, Dropbox, a mailer's Google account): its page posts the tokens back to the WordPress admin, and they were lost.
 * A pass is opened from the back office by someone signed in, for `pass_duration` seconds (10 minutes): a cookie
 * `SameSite=None` tied to their session. The gate stays closed to everybody else; for them, requests from other sites
 * get through during those minutes, as before the gate (the application's own checks still apply: WordPress's nonces).
 *
 * Stored like sessions: one file per pass in <data>/passes/ (0711), named after the SHA-1 of the cookie, which Apache
 * computes (lock 1); PHP also checks its expiry and that its session still exists (locks 2 and 3), and `bin/gate cron`
 * deletes the expired and the orphaned. One pass per session: opening again replaces it.
 */
final class Passes
{
    public function __construct(private readonly Config $config, private readonly Sessions $sessions)
    {
    }

    /** @return array{id: string, expires: int} the cookie value and the end; null: no such session */
    public function open(mixed $sessionId): ?array
    {
        $session = $this->sessions->get($sessionId);
        if ($session === null) {
            return null;
        }
        $this->close($session['key']);
        $dir = $this->config->passesDir();
        if (!is_dir($dir) && !@mkdir($dir, 0711) && !is_dir($dir)) {
            throw new \RuntimeException('cannot create the passes directory');
        }
        $id = bin2hex(random_bytes(32));
        $now = time();
        // Never past the session it belongs to.
        $expires = min($now + (int) $this->config->get('pass_duration'), $session['expires']);
        $file = $this->file(Sessions::key($id));
        $data = ['user' => $session['user'], 'session' => $session['key'], 'created' => $now, 'expires' => $expires];
        if (file_put_contents($file, json_encode($data), LOCK_EX) === false) {
            throw new \RuntimeException('cannot write the pass file');
        }
        chmod($file, 0600);
        return ['id' => $id, 'expires' => $expires];
    }

    /** @return array{key: string, user: string, session: string, created: int, expires: int}|null  null: none, expired, or its session ended */
    public function get(mixed $id): ?array
    {
        return Sessions::isValidId($id) ? $this->read(Sessions::key($id)) : null;
    }

    /** The open pass of a session (by its file name), if any. */
    public function ofSession(string $sessionKey): ?array
    {
        foreach ($this->all() as $pass) {
            if ($pass['session'] === $sessionKey) {
                return $pass;
            }
        }
        return null;
    }

    /** Closes the passes of a session (by its file name). Returns how many. */
    public function close(string $sessionKey): int
    {
        $count = 0;
        foreach ($this->all() as $pass) {
            if ($pass['session'] === $sessionKey) {
                @unlink($this->file($pass['key']));
                $count++;
            }
        }
        return $count;
    }

    /** @return list<array{key: string, user: string, session: string, created: int, expires: int}> live passes; others are deleted */
    public function all(): array
    {
        $passes = [];
        foreach (@scandir($this->config->passesDir()) ?: [] as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            if (preg_match('/\A[a-f0-9]{40}\z/', $name) !== 1) {
                @unlink($this->file($name));
            } elseif (($pass = $this->read($name)) !== null) {
                $passes[] = $pass;
            }
        }
        return $passes;
    }

    /** Deletes expired and orphaned passes (run by cron: Apache cannot read a file's age). Returns how many are left. */
    public function cleanup(): int
    {
        return count($this->all());
    }

    private function read(string $key): ?array
    {
        $raw = @file_get_contents($this->file($key));
        if ($raw === false) {
            return null;
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || !is_string($data['user'] ?? null) || !is_string($data['session'] ?? null)
            || !is_int($data['expires'] ?? null) || $data['expires'] <= time()
            || preg_match('/\A[a-f0-9]{40}\z/', $data['session']) !== 1 || $this->sessions->getByKey($data['session']) === null) {
            @unlink($this->file($key));
            return null;
        }
        return ['key' => $key, 'user' => $data['user'], 'session' => $data['session'], 'created' => (int) ($data['created'] ?? 0),
            'expires' => $data['expires']];
    }

    private function file(string $key): string
    {
        return $this->config->passesDir() . '/' . $key;
    }
}
