<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Pending sign-in or enrollment steps (WebAuthn challenge, TOTP secret being set up): one file each in
 * <data>/ceremonies/, used once, valid 5 minutes.
 */
final class Ceremonies
{
    private const LIFETIME = 300;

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
        file_put_contents($file, json_encode(['type' => $type, 'expires' => time() + self::LIFETIME] + $data), LOCK_EX);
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

    private function cleanup(): void
    {
        foreach (glob("{$this->dir}/*") ?: [] as $file) {
            if (filemtime($file) < time() - self::LIFETIME) {
                @unlink($file);
            }
        }
    }
}
