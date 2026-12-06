<?php

declare(strict_types=1);

namespace BackofficeGate\Tests;

use BackofficeGate\Ceremonies;
use BackofficeGate\Config;
use BackofficeGate\Encoding;
use BackofficeGate\RateLimiter;
use BackofficeGate\Sessions;
use BackofficeGate\Tokens;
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
        mkdir("{$this->dir}/tokens", 0711);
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
        self::assertSame(0600, fileperms("{$this->dir}/sessions/" . sha1($id)) & 0777);
        $sessions->destroy($id);
        self::assertNull($sessions->get($id));
        self::assertFileDoesNotExist("{$this->dir}/sessions/" . sha1($id));
    }

    public function testSessionFileIsNotTheCookie(): void
    {
        $sessions = new Sessions($this->config);
        $id = $sessions->create('alice');
        self::assertFileDoesNotExist("{$this->dir}/sessions/$id");
        self::assertSame([sha1($id)], array_values(array_diff(scandir("{$this->dir}/sessions"), ['.', '..'])));
    }

    public function testTokenScope(): void
    {
        $tokens = new Tokens($this->config);
        $token = $tokens->add('agent', ['/wp-json/*'], ['get', 'POST']);
        self::assertMatchesRegularExpression(Tokens::FORMAT, $token);
        self::assertFileExists("{$this->dir}/tokens/" . sha1($token));
        self::assertSame(0600, fileperms("{$this->dir}/tokens/" . sha1($token)) & 0777);
        self::assertStringNotContainsString($token, (string) file_get_contents("{$this->dir}/tokens/" . sha1($token)));

        self::assertNotNull($tokens->allows($token, 'GET', '/wp-json/wp/v2/posts'));
        self::assertNotNull($tokens->allows($token, 'HEAD', '/wp-json/'), 'HEAD comes with GET');
        self::assertNotNull($tokens->allows($token, 'POST', '/wp-json/wp/v2/posts'));
        self::assertNull($tokens->allows($token, 'DELETE', '/wp-json/wp/v2/posts/1'), 'method not granted');
        self::assertNull($tokens->allows($token, 'GET', '/wp-admin/'), 'path not granted');
        self::assertNull($tokens->allows($token . 'x', 'GET', '/wp-json/'), 'malformed');
        self::assertNull($tokens->allows('bgt_' . str_repeat('A', 43), 'GET', '/wp-json/'), 'unknown');
        self::assertNull($tokens->allows(['x'], 'GET', '/wp-json/'));
    }

    public function testTokenRevokeAndExpiry(): void
    {
        $tokens = new Tokens($this->config);
        $a = $tokens->add('a', ['/*'], ['GET']);
        $b = $tokens->add('b', ['/*'], ['GET'], 30);
        self::assertSame(['a', 'b'], array_column($tokens->all(), 'name'));
        self::assertTrue($tokens->revoke('a'));
        self::assertNull($tokens->allows($a, 'GET', '/'));
        self::assertFalse($tokens->revoke('a'));

        $file = "{$this->dir}/tokens/" . sha1($b);
        $data = json_decode((string) file_get_contents($file), true);
        file_put_contents($file, json_encode(['expires' => time() - 1] + $data));
        self::assertNull($tokens->allows($b, 'GET', '/'));
        self::assertFileDoesNotExist($file, 'an expired token file is deleted, so Apache refuses it too');
    }

    public function testTokenRefusals(): void
    {
        $tokens = new Tokens($this->config);
        $tokens->add('a', ['/*'], ['GET']);
        $cases = [
            'same name' => fn () => $tokens->add('a', ['/*'], ['GET']),
            'bad name' => fn () => $tokens->add('a b', ['/*'], ['GET']),
            'no path' => fn () => $tokens->add('c', [], ['GET']),
            'path with Apache syntax' => fn () => $tokens->add('c', ['/a$'], ['GET']),
            'unknown method' => fn () => $tokens->add('c', ['/*'], ['TRACE']),
            'no method' => fn () => $tokens->add('c', ['/*'], []),
            'zero days' => fn () => $tokens->add('c', ['/*'], ['GET'], 0),
        ];
        foreach ($cases as $label => $case) {
            try {
                $case();
                self::fail("accepted: $label");
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testExpiredSessionIsDeleted(): void
    {
        $sessions = new Sessions($this->config);
        $id = $sessions->create('alice');
        file_put_contents("{$this->dir}/sessions/" . sha1($id), json_encode(['user' => 'alice', 'created' => 1, 'expires' => time() - 1]));
        self::assertSame(0, $sessions->cleanup());
        self::assertFileDoesNotExist("{$this->dir}/sessions/" . sha1($id));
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

    public function testRemoveOnePasskeyOrReset(): void
    {
        $users = new Users($this->config);
        $users->add('alice', 'Alice');
        foreach (['phone', 'laptop', 'key'] as $label) {
            $users->addPasskey('alice', Encoding::base64UrlEncode($label), 'PEM', 0, $label);
        }
        self::assertNull($users->removePasskey('alice', 4));
        self::assertNull($users->removePasskey('alice', 0));
        self::assertSame('laptop', $users->removePasskey('alice', 2));
        self::assertNull($users->findPasskey(Encoding::base64UrlEncode('laptop')));
        self::assertSame(['phone', 'key'], array_column($users->find('alice')['passkeys'], 'label'));

        $users->setFallback('alice', password_hash('x', PASSWORD_DEFAULT), 'SECRET');
        self::assertTrue($users->resetCredentials('alice'));
        $alice = $users->find('alice');
        self::assertSame([], $alice['passkeys']);
        self::assertArrayNotHasKey('totp_secret', $alice);
        self::assertArrayNotHasKey('password_hash', $alice);
        self::assertNull($users->findPasskey(Encoding::base64UrlEncode('phone')));
        self::assertFalse($users->resetCredentials('bob'));
    }

    public function testEnrollmentLinkCannotBeUsedTwiceEvenAtOnce(): void
    {
        $users = new Users($this->config);
        $token = $users->add('alice', 'Alice');
        self::assertFalse($users->addPasskey('alice', Encoding::base64UrlEncode('x'), 'PEM', 0, '', 'not-the-token'));
        self::assertTrue($users->addPasskey('alice', Encoding::base64UrlEncode('a'), 'PEM', 0, '', $token));
        self::assertFalse($users->addPasskey('alice', Encoding::base64UrlEncode('b'), 'PEM', 0, '', $token));
        self::assertCount(1, $users->find('alice')['passkeys']);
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
