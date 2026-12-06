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
    private const LONGEST = 1800;

    private readonly string $dir;

    public function __construct(Config $config)
    {
        $this->dir = $config->dataDir . '/ceremonies';
    }

    /** @param array<string, mixed> $data */
    public function start(string $type, array $data): string
    {
        $this->cleanup();
        $id = bin2hex(random_bytes(16));
        $file = "{$this->dir}/$id";
        file_put_contents($file, json_encode(['type' => $type, 'expires' => time() + (self::LIFETIMES[$type] ?? self::LIFETIME)] + $data), LOCK_EX);
        chmod($file, 0600);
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

    private function cleanup(): void
    {
        foreach (glob("{$this->dir}/*") ?: [] as $file) {
            if (filemtime($file) < time() - self::LONGEST) {
                @unlink($file);
            }
        }
    }
}
