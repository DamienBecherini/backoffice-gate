<?php

declare(strict_types=1);

namespace BackofficeGate\Tests;

use BackofficeGate\Ceremonies;
use BackofficeGate\Config;
use BackofficeGate\Encoding;
use BackofficeGate\RateLimiter;
use BackofficeGate\Sessions;
use BackofficeGate\Users;
use PHPUnit\Framework\TestCase;

/** Sessions, people, rate limits, ceremonies, on a temporary data directory. */
final class StoresTest extends TestCase
{
    private string $dir;
    private Config $config;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/gate-test-' . bin2hex(random_bytes(4));
        mkdir("{$this->dir}/sessions", 0711, true);
        mkdir("{$this->dir}/ceremonies", 0700);
        $this->config = Config::fromArray($this->dir, ['origin' => 'https://cms.example.com', 'session_duration' => 60]);
    }

    protected function tearDown(): void
    {
        exec('rm -rf ' . escapeshellarg($this->dir));
    }

    public function testSessionLifecycle(): void
    {
        $sessions = new Sessions($this->config);
        $id = $sessions->create('alice');
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $id);
        self::assertSame('alice', $sessions->get($id)['user']);
        self::assertSame(0600, fileperms("{$this->dir}/sessions/$id") & 0777);
        $sessions->destroy($id);
        self::assertNull($sessions->get($id));
        self::assertFileDoesNotExist("{$this->dir}/sessions/$id");
    }

    public function testExpiredSessionIsDeleted(): void
    {
        $sessions = new Sessions($this->config);
        $id = $sessions->create('alice');
        file_put_contents("{$this->dir}/sessions/$id", json_encode(['user' => 'alice', 'created' => 1, 'expires' => time() - 1]));
        self::assertSame(0, $sessions->cleanup());
        self::assertFileDoesNotExist("{$this->dir}/sessions/$id");
    }

    public function testSessionIdsThatAreNotIds(): void
    {
        $sessions = new Sessions($this->config);
        foreach (['../config.php', str_repeat('A', 64), str_repeat('a', 63), '', null, ['x']] as $id) {
            self::assertNull($sessions->get($id));
        }
    }

    public function testEnrollmentTokenIsSingleUseAndStoredHashed(): void
    {
        $users = new Users($this->config);
        $token = $users->add('alice', 'Alice');
        self::assertStringNotContainsString($token, (string) file_get_contents("{$this->dir}/users.json"));
        self::assertSame('alice', $users->findByEnrollmentToken($token));
        self::assertNull($users->findByEnrollmentToken('nope'));
        $users->addPasskey('alice', Encoding::base64UrlEncode('cred'), 'PEM', 0, 'laptop');
        self::assertNull($users->findByEnrollmentToken($token));
        self::assertSame('alice', $users->findPasskey(Encoding::base64UrlEncode('cred'))[0]);
    }

    public function testInvalidNamesRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new Users($this->config))->add('../alice', '');
    }

    public function testTotpSliceCannotBeReplayed(): void
    {
        $users = new Users($this->config);
        $users->add('alice', '');
        $users->setFallback('alice', password_hash('x', PASSWORD_DEFAULT), 'SECRET');
        self::assertTrue($users->useTotpSlice('alice', 100));
        self::assertFalse($users->useTotpSlice('alice', 100));
        self::assertFalse($users->useTotpSlice('alice', 99));
        self::assertTrue($users->useTotpSlice('alice', 101));
    }

    public function testRateLimiter(): void
    {
        $limiter = new RateLimiter($this->config);
        $key = RateLimiter::ipKey('203.0.113.7');
        self::assertStringNotContainsString('203.0.113.7', $key);
        for ($i = 0; $i < RateLimiter::LIMITS['user'][0]; $i++) {
            self::assertFalse($limiter->blocked('user:alice'));
            $limiter->fail('user:alice', $key);
        }
        self::assertTrue($limiter->blocked('user:alice'));
        self::assertFalse($limiter->blocked($key));
        self::assertFalse($limiter->blocked('user:bob'));
    }

    public function testCeremonyIsSingleUseAndTyped(): void
    {
        $ceremonies = new Ceremonies($this->config);
        $id = $ceremonies->start('login', ['challenge' => 'abc']);
        self::assertNull($ceremonies->take($id, 'enroll'), 'wrong type');
        $id = $ceremonies->start('login', ['challenge' => 'abc']);
        self::assertSame('abc', $ceremonies->take($id, 'login')['challenge']);
        self::assertNull($ceremonies->take($id, 'login'), 'second use');
        self::assertNull($ceremonies->take('../users.json', 'login'));
    }
}
