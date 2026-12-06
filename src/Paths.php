<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Which URL paths the gate protects. Patterns are paths where `*` stands for any run of characters, `/` included:
 * `/*` is the whole site, `/admin*` everything under /admin.
 */
final class Paths
{
    /** The gate's own pages and assets: always reachable, or nobody could sign in. */
    public const GATE_PREFIX = '/__gate/';

    /**
     * Patterns end up in Apache rules (lock 1): only characters that cannot change the rule's syntax. A path starting
     * with `/`, then letters, digits, `.`, `_`, `~`, `/`, `-` and `*`.
     */
    public static function assertPattern(mixed $pattern): string
    {
        if (!is_string($pattern) || preg_match('#\A/[A-Za-z0-9._~/*-]*\z#', $pattern) !== 1) {
            throw new \InvalidArgumentException('path pattern not allowed: ' . var_export($pattern, true));
        }
        return $pattern;
    }

    public static function matches(string $pattern, string $path): bool
    {
        $regex = '#\A' . str_replace('\*', '.*', preg_quote($pattern, '#')) . '\z#s';
        return preg_match($regex, $path) === 1;
    }

    /** @param list<string> $patterns */
    public static function matchesAny(array $patterns, string $path): bool
    {
        foreach ($patterns as $pattern) {
            if (self::matches($pattern, $path)) {
                return true;
            }
        }
        return false;
    }

    public static function isProtected(Config $config, string $path): bool
    {
        if (str_starts_with($path, self::GATE_PREFIX)) {
            return false;
        }
        return self::matchesAny((array) $config->get('protect'), $path)
            && !self::matchesAny((array) $config->get('public'), $path);
    }

    /**
     * Path part of a request URI, decoded, with empty, `.` and `..` segments resolved (so `/__gate/../x` is not public).
     * Not parse_url(): it reads `//host/…` as a host, and `//x/__gate/…` would then look like a gate page.
     */
    public static function normalize(string $uri): string
    {
        $path = rawurldecode(preg_split('/[?#]/', $uri, 2)[0]);
        $segments = [];
        foreach (explode('/', $path) as $segment) {
            if ($segment === '..') {
                array_pop($segments);
            } elseif ($segment !== '.' && $segment !== '') {
                $segments[] = $segment;
            }
        }
        $normalized = '/' . implode('/', $segments);
        return str_ends_with($path, '/') && $normalized !== '/' ? $normalized . '/' : $normalized;
    }

    /** Where to go after signing in: a local path only, never another site (`//host`, `/\host`, `https://…`). */
    public static function safeNext(mixed $next): string
    {
        if (!is_string($next) || !str_starts_with($next, '/') || str_starts_with($next, '//')
            || str_contains($next, '\\') || preg_match('/[\x00-\x1f\x7f]/', $next) === 1
            || str_starts_with($next, self::GATE_PREFIX)) {
            return '/';
        }
        return $next;
    }
}
