<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Settings of one protected site, read from <data directory>/config.php (written by the installer).
 */
final class Config
{
    private const DEFAULTS = [
        'site_name' => 'Back office',
        'origin' => 'https://localhost',   // scheme and host the browser sees, without a trailing slash
        'session_duration' => 43200,       // seconds (12 h)
        'protect' => ['/*'],
        'public' => ['/.well-known/*'],
        'enrollment_lifetime' => 259200,   // seconds (72 h)
        'pass_duration' => 600,            // seconds (10 min): a pass for requests from other sites (Passes)
        'lang' => 'en',                    // texts shown to people: en, or a catalogue in lang/ (fr)
    ];

    /** @param array<string, mixed> $values */
    private function __construct(public readonly string $dataDir, private readonly array $values)
    {
    }

    public static function load(string $dataDir): self
    {
        $dataDir = rtrim($dataDir, '/');
        $values = is_file("$dataDir/config.php") ? require "$dataDir/config.php" : [];
        if (!is_array($values)) {
            throw new \RuntimeException("$dataDir/config.php must return an array");
        }
        return new self($dataDir, $values + self::DEFAULTS);
    }

    /** @param array<string, mixed> $values */
    public static function fromArray(string $dataDir, array $values): self
    {
        return new self(rtrim($dataDir, '/'), $values + self::DEFAULTS);
    }

    public function get(string $key): mixed
    {
        return $this->values[$key] ?? null;
    }

    public function origin(): string
    {
        return rtrim((string) $this->values['origin'], '/');
    }

    public function https(): bool
    {
        return str_starts_with($this->origin(), 'https://');
    }

    /** WebAuthn relying party id: the host of the origin. */
    public function rpId(): string
    {
        return (string) parse_url($this->origin(), PHP_URL_HOST);
    }

    /** `__Host-` prefix over HTTPS: the browser then refuses the cookie unless Secure, Path=/ and no Domain. */
    public function cookieName(): string
    {
        return $this->https() ? '__Host-gate' : 'gate';
    }

    /** Cookie of a pass (Passes): the session cookie's name and `-x`. Not matched by the session's rule (`=` follows it). */
    public function passCookieName(): string
    {
        return $this->cookieName() . '-x';
    }

    public function passesDir(): string
    {
        return $this->dataDir . '/passes';
    }

    /** WordPress checking its own home page after an update (Loopbacks). */
    public function loopbacksDir(): string
    {
        return $this->dataDir . '/loopbacks';
    }

    /** Key for what is stored hashed but could be guessed back (IP addresses); written by the installer. */
    public function secret(): string
    {
        return (string) ($this->values['secret'] ?? '');
    }

    public function sessionsDir(): string
    {
        return $this->dataDir . '/sessions';
    }

    public function tokensDir(): string
    {
        return $this->dataDir . '/tokens';
    }
}
