<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Attempts counted over a sliding window, in <data>/ratelimit.json. Keys: `ip:<hash>` (failures of an address),
 * `user:<name>`, `all` (failures on password and code), `ask:<hash>` (sign-in steps an address opened).
 * Addresses are stored as a keyed hash (the settings' secret): they cannot be found back by trying them all. An IPv6
 * address counts as its /64, which is what one subscriber gets.
 */
final class RateLimiter
{
    /** [maximum failures, window in seconds] */
    public const LIMITS = [
        'ip' => [10, 900],
        'user' => [5, 900],
        'all' => [100, 3600],
        'ask' => [30, 300],
    ];

    private readonly JsonStore $store;
    private readonly string $secret;

    public function __construct(Config $config)
    {
        $this->store = new JsonStore($config->dataDir . '/ratelimit.json');
        $this->secret = $config->secret();
    }

    public function ipKey(string $ip, string $kind = 'ip'): string
    {
        return $kind . ':' . substr(hash_hmac('sha256', self::network($ip), $this->secret), 0, 32);
    }

    /** The address, or for IPv6 its /64 (IPv4 written as IPv6 stays one address). */
    public static function network(string $ip): string
    {
        $packed = @inet_pton($ip);
        if ($packed === false || strlen($packed) !== 16 || str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            return $ip;
        }
        return bin2hex(substr($packed, 0, 8)) . '/64';
    }

    public function blocked(string $key): bool
    {
        [$max, $window] = self::LIMITS[strtok($key, ':')] ?? self::LIMITS['ip'];
        $since = time() - $window;
        $recent = array_filter($this->store->read()[$key] ?? [], fn ($t) => $t > $since);
        return count($recent) >= $max;
    }

    public function fail(string ...$keys): void
    {
        $now = time();
        $this->store->update(function (array &$data) use ($keys, $now): void {
            foreach ($keys as $key) {
                $data[$key][] = $now;
            }
            foreach ($data as $key => $times) {
                [, $window] = self::LIMITS[strtok((string) $key, ':')] ?? self::LIMITS['ip'];
                $data[$key] = array_values(array_filter((array) $times, fn ($t) => $t > $now - $window));
                if ($data[$key] === []) {
                    unset($data[$key]);
                }
            }
        });
    }
}
