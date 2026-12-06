<?php

declare(strict_types=1);

namespace BackofficeGate\Tests;

use BackofficeGate\Config;
use BackofficeGate\Paths;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PathsTest extends TestCase
{
    /** @return array<string, array{mixed, string}> */
    public static function nextValues(): array
    {
        return [
            'local path' => ['/wp-admin/post.php?post=3', '/wp-admin/post.php?post=3'],
            'root' => ['/', '/'],
            'other site, scheme' => ['https://evil.example/', '/'],
            'other site, protocol-relative' => ['//evil.example/', '/'],
            'backslash trick' => ['/\\evil.example', '/'],
            'relative' => ['wp-admin/', '/'],
            'control character' => ["/a\nLocation: x", '/'],
            'gate page (loop)' => ['/__gate/login.php', '/'],
            'not a string' => [['/'], '/'],
            'missing' => [null, '/'],
        ];
    }

    #[DataProvider('nextValues')]
    public function testSafeNext(mixed $next, string $expected): void
    {
        self::assertSame($expected, Paths::safeNext($next));
    }

    /** @return array<string, array{string, string}> */
    public static function uris(): array
    {
        return [
            'plain' => ['/wp-admin/', '/wp-admin/'],
            'query dropped' => ['/a/b.php?x=1', '/a/b.php'],
            'dot dot out of the gate' => ['/__gate/../wp-admin/', '/wp-admin/'],
            'encoded dot dot' => ['/__gate/%2e%2e/index.php', '/index.php'],
            'double slash' => ['//__gate//login.php', '/__gate/login.php'],
            'above the root' => ['/../../etc/passwd', '/etc/passwd'],
            'host-like start' => ['//x/__gate/login.php', '/x/__gate/login.php'],
            'fragment' => ['/a#b', '/a'],
        ];
    }

    #[DataProvider('uris')]
    public function testNormalize(string $uri, string $expected): void
    {
        self::assertSame($expected, Paths::normalize($uri));
    }

    public function testProtection(): void
    {
        // Public paths are for files Apache serves (lock 1); in PHP nothing is public, not even the gate's prefix:
        // behind a front controller the address does not say which script runs.
        $config = Config::fromArray('/tmp', ['protect' => ['/admin*', '/panel/*'], 'public' => ['/admin/hook.php']]);
        self::assertTrue(Paths::isProtected($config, '/admin/'));
        self::assertTrue(Paths::isProtected($config, '/administrator'));
        self::assertTrue(Paths::isProtected($config, '/panel/x'));
        self::assertFalse(Paths::isProtected($config, '/panel'));
        self::assertFalse(Paths::isProtected($config, '/blog/'));
        self::assertTrue(Paths::isProtected($config, '/admin/hook.php'));
        self::assertTrue(Paths::isProtected(Config::fromArray('/tmp', []), '/__gate/login.php'));
        self::assertTrue(Paths::isProtected(Config::fromArray('/tmp', []), '/.well-known/x'));
    }

    public function testPatternIsNotARegex(): void
    {
        self::assertFalse(Paths::matches('/a.b', '/axb'));
        self::assertTrue(Paths::matches('/a.b', '/a.b'));
    }
}
