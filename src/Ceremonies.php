<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Pending sign-in or enrollment steps (WebAuthn challenge, TOTP secret being set up): one file each in
 * <data>/ceremonies/, used once, valid 5 minutes (30 for setting up the backup method: install an app, scan, choose
 * a password).
 */
final class Ceremonies
{
    private const LIFETIME = 300;
    private const LIFETIMES = ['fallback' => 1800];
    private const MAX_PENDING = 5000;

    private readonly string $dir;

    public function __construct(Config $config)
    {
        $this->dir = $config->dataDir . '/ceremonies';
    }

    /**
     * @param array<string, mixed> $data
     * @return ?string null when too many steps are pending (someone is flooding): the caller answers « later »
     */
    public function start(string $type, array $data): ?string
    {
        if ($this->cleanup() >= self::MAX_PENDING) {
            return null;
        }
        $id = bin2hex(random_bytes(16));
        $file = "{$this->dir}/$id";
        $expires = time() + (self::LIFETIMES[$type] ?? self::LIFETIME);
        file_put_contents($file, json_encode(['type' => $type, 'expires' => $expires] + $data), LOCK_EX);
        chmod($file, 0600);
        touch($file, $expires);   // the file's date is its expiry: cleanup() need not read it
        return $id;
    }

    /** @return array<string, mixed>|null the data, if the ceremony exists, has this type and has not expired; deleted */
    public function take(mixed $id, string $type): ?array
    {
        if (!is_string($id) || preg_match('/\A[a-f0-9]{32}\z/', $id) !== 1) {
            return null;
        }
        $file = "{$this->dir}/$id";
        $raw = @file_get_contents($file);
        if ($raw === false || !@unlink($file)) {
            return null;  // unlink fails if another request took it first
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || ($data['type'] ?? null) !== $type || (int) ($data['expires'] ?? 0) <= time()) {
            return null;
        }
        return $data;
    }

    /**
     * The data without using it up (a typo in a form must not end the step); take() it once the answer is right.
     *
     * @return array<string, mixed>|null
     */
    public function peek(mixed $id, string $type): ?array
    {
        if (!is_string($id) || preg_match('/\A[a-f0-9]{32}\z/', $id) !== 1) {
            return null;
        }
        $data = json_decode((string) @file_get_contents("{$this->dir}/$id"), true);
        if (!is_array($data) || ($data['type'] ?? null) !== $type || (int) ($data['expires'] ?? 0) <= time()) {
            return null;
        }
        return $data;
    }

    /** Deletes what has expired; returns how many steps are still pending. */
    private function cleanup(): int
    {
        $now = time();
        $pending = 0;
        foreach (glob("{$this->dir}/*") ?: [] as $file) {
            if (filemtime($file) < $now) {
                @unlink($file);
            } else {
                $pending++;
            }
        }
        return $pending;
    }
}
