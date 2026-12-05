<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Failed attempts counted over a sliding window, in <data>/ratelimit.json. Keys: `ip:<hash>`, `user:<name>`, `all`.
 * IP addresses are stored hashed.
 */
final class RateLimiter
{
    /** [maximum failures, window in seconds] */
    public const LIMITS = [
        'ip' => [10, 900],
        'user' => [5, 900],
        'all' => [100, 3600],
    ];

    private readonly JsonStore $store;

    public function __construct(Config $config)
    {
        $this->store = new JsonStore($config->dataDir . '/ratelimit.json');
    }

    public static function ipKey(string $ip): string
    {
        return 'ip:' . substr(hash('sha256', $ip), 0, 32);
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
