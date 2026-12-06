<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Tokens for AI agents and scripts: sent in the X-Gate-Token header (never in Authorization, which applications use for
 * their own credentials), each limited to some paths and HTTP methods, revocable one by one, optionally expiring.
 *
 * One file per token in <data>/tokens/, named after the SHA-1 of the token: the token itself is stored nowhere, it is
 * shown once when created. Apache checks the hash, the file and the scope (rules written per token in the .htaccess
 * block, lock 1); PHP checks the same file, the scope and the expiry (locks 2 and 3).
 */
final class Tokens
{
    public const HEADER = 'X-Gate-Token';
    public const FORMAT = '/\Abgt_[A-Za-z0-9_-]{43}\z/';
    public const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];

    public function __construct(private readonly Config $config)
    {
    }

    public static function isWellFormed(mixed $token): bool
    {
        return is_string($token) && preg_match(self::FORMAT, $token) === 1;
    }

    /**
     * @param list<string> $paths patterns, as in the profile (`/wp-json/*`)
     * @param list<string> $methods HTTP methods; HEAD comes with GET
     * @return string the token, shown once
     */
    public function add(string $name, array $paths, array $methods, ?int $days = null): string
    {
        if (!Users::isValidName($name)) {
            throw new \InvalidArgumentException('name: letters, digits, dot, dash, underscore; 64 characters at most');
        }
        if ($this->find($name) !== null) {
            throw new \InvalidArgumentException("a token named $name exists: revoke it first");
        }
        if ($paths === []) {
            throw new \InvalidArgumentException('--paths is missing, e.g. --paths=/wp-json/*');
        }
        foreach ($paths as $path) {
            Paths::assertPattern($path);
        }
        $methods = array_values(array_unique(array_map('strtoupper', $methods)));
        if ($methods === [] || array_diff($methods, self::METHODS) !== []) {
            throw new \InvalidArgumentException('--methods: some of ' . implode(',', self::METHODS));
        }
        if (in_array('GET', $methods, true) && !in_array('HEAD', $methods, true)) {
            $methods[] = 'HEAD';
        }
        if ($days !== null && $days < 1) {
            throw new \InvalidArgumentException('--days: 1 at least');
        }

        $token = 'bgt_' . Encoding::randomToken();
        $now = time();
        $file = $this->file(sha1($token));
        $data = ['name' => $name, 'paths' => array_values($paths), 'methods' => $methods, 'created' => $now,
            'expires' => $days !== null ? $now + $days * 86400 : null];
        if (file_put_contents($file, json_encode($data, JSON_UNESCAPED_SLASHES), LOCK_EX) === false) {
            throw new \RuntimeException('cannot write the token file');
        }
        chmod($file, 0600);
        return $token;
    }

    /** The token's settings if it may make this request, null otherwise. */
    public function allows(mixed $token, string $method, string $path): ?array
    {
        if (!self::isWellFormed($token)) {
            return null;
        }
        $data = $this->read(sha1($token));
        if ($data === null || !in_array(strtoupper($method), $data['methods'], true)
            || !Paths::matchesAny($data['paths'], $path) || str_starts_with($path, Paths::GATE_PREFIX)) {
            return null;
        }
        return $data;
    }

    /** @return list<array{key: string, name: string, paths: list<string>, methods: list<string>, created: int, expires: ?int}> live tokens; expired ones are deleted */
    public function all(): array
    {
        $dir = $this->config->tokensDir();
        $tokens = [];
        foreach (is_dir($dir) ? scandir($dir) ?: [] : [] as $key) {
            if (preg_match('/\A[a-f0-9]{40}\z/', $key) === 1 && ($data = $this->read($key)) !== null) {
                $tokens[] = $data;
            }
        }
        usort($tokens, fn ($a, $b) => strcmp($a['name'], $b['name']));
        return $tokens;
    }

    public function find(string $name): ?array
    {
        foreach ($this->all() as $token) {
            if ($token['name'] === $name) {
                return $token;
            }
        }
        return null;
    }

    public function revoke(string $name): bool
    {
        $token = $this->find($name);
        return $token !== null && @unlink($this->file($token['key']));
    }

    /** @return array{key: string, name: string, paths: list<string>, methods: list<string>, created: int, expires: ?int}|null */
    private function read(string $key): ?array
    {
        $raw = @file_get_contents($this->file($key));
        $data = $raw === false ? null : json_decode($raw, true);
        if (!is_array($data) || !is_string($data['name'] ?? null) || !is_array($data['paths'] ?? null)
            || !is_array($data['methods'] ?? null)) {
            return null;
        }
        $expires = $data['expires'] ?? null;
        if (is_int($expires) && $expires <= time()) {
            @unlink($this->file($key));   // Apache only sees the file: deleting it is what ends the token there
            return null;
        }
        return ['key' => $key, 'name' => $data['name'], 'paths' => array_values(array_filter($data['paths'], 'is_string')),
            'methods' => array_values(array_filter($data['methods'], 'is_string')), 'created' => (int) ($data['created'] ?? 0),
            'expires' => is_int($expires) ? $expires : null];
    }

    private function file(string $key): string
    {
        return $this->config->tokensDir() . '/' . $key;
    }
}
