<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Sessions: one file per session in <data>/sessions/, named after the SHA-1 of the session id (the id is 64 hex
 * characters, the cookie value). Apache computes the same SHA-1 and only tests that the file exists (lock 1); PHP also
 * reads its expiry (locks 2 and 3). A copy of the directory (a backup) holds no usable cookie.
 * The directory is mode 0711: the web server can reach a file by name, nobody can list it.
 */
final class Sessions
{
    public function __construct(private readonly Config $config)
    {
    }

    public static function isValidId(mixed $id): bool
    {
        return is_string($id) && preg_match('/\A[a-f0-9]{64}\z/', $id) === 1;
    }

    /** File name of a session: what Apache computes with sha1() in the .htaccess block. */
    public static function key(string $id): string
    {
        return sha1($id);
    }

    public function create(string $user): string
    {
        $id = bin2hex(random_bytes(32));
        $now = time();
        $file = $this->file(self::key($id));
        $data = ['user' => $user, 'created' => $now, 'expires' => $now + (int) $this->config->get('session_duration')];
        if (file_put_contents($file, json_encode($data), LOCK_EX) === false) {
            throw new \RuntimeException('cannot write the session file');
        }
        chmod($file, 0600);
        return $id;
    }

    /** @return array{key: string, user: string, created: int, expires: int}|null  null: no such session, or expired */
    public function get(mixed $id): ?array
    {
        return self::isValidId($id) ? $this->read(self::key($id)) : null;
    }

    /** @return array{key: string, user: string, created: int, expires: int}|null by file name (what a pass refers to) */
    public function getByKey(string $key): ?array
    {
        return preg_match('/\A[a-f0-9]{40}\z/', $key) === 1 ? $this->read($key) : null;
    }

    public function destroy(mixed $id): void
    {
        if (self::isValidId($id)) {
            @unlink($this->file(self::key($id)));
        }
    }

    /** @return list<array{key: string, user: string, created: int, expires: int}> live sessions; expired ones are deleted */
    public function all(): array
    {
        $sessions = [];
        foreach (scandir($this->config->sessionsDir()) ?: [] as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            if (preg_match('/\A[a-f0-9]{40}\z/', $name) !== 1) {
                @unlink($this->file($name));   // not a session file (an older format, a leftover)
            } elseif (($session = $this->read($name)) !== null) {
                $sessions[] = $session;
            }
        }
        return $sessions;
    }

    /** Deletes expired sessions (run by cron: Apache cannot read a file's age). Returns how many are left. */
    public function cleanup(): int
    {
        return count($this->all());
    }

    public function destroyUser(string $user): int
    {
        $count = 0;
        foreach ($this->all() as $session) {
            if ($session['user'] === $user) {
                @unlink($this->file($session['key']));
                $count++;
            }
        }
        return $count;
    }

    /** @return array{key: string, user: string, created: int, expires: int}|null */
    private function read(string $key): ?array
    {
        $raw = @file_get_contents($this->file($key));
        if ($raw === false) {
            return null;
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || !is_string($data['user'] ?? null) || !is_int($data['expires'] ?? null)
            || $data['expires'] <= time()) {
            @unlink($this->file($key));
            return null;
        }
        return ['key' => $key, 'user' => $data['user'], 'created' => (int) ($data['created'] ?? 0),
            'expires' => $data['expires']];
    }

    private function file(string $key): string
    {
        return $this->config->sessionsDir() . '/' . $key;
    }
}
