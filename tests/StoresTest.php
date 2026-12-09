<?php

declare(strict_types=1);

namespace BackofficeGate\Tests;

use BackofficeGate\Ceremonies;
use BackofficeGate\Config;
use BackofficeGate\Encoding;
use BackofficeGate\Loopbacks;
use BackofficeGate\Passes;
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

    public function testPassBelongsToASessionAndEnds(): void
    {
        $config = Config::fromArray($this->dir, ['origin' => 'https://cms.example.com', 'session_duration' => 3600, 'pass_duration' => 600]);
        $sessions = new Sessions($config);
        $passes = new Passes($config, $sessions);
        self::assertNull($passes->open(str_repeat('a', 64)), 'no pass without a session');
        self::assertNull($passes->open(null));

        $session = $sessions->create('alice');
        $pass = $passes->open($session);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $pass['id']);
        self::assertNotSame($session, $pass['id']);
        self::assertEqualsWithDelta(time() + 600, $pass['expires'], 2);
        self::assertSame('alice', $passes->get($pass['id'])['user']);
        self::assertSame(sha1($session), $passes->get($pass['id'])['session']);
        self::assertSame(0711, fileperms("{$this->dir}/passes") & 0777);
        self::assertSame(0600, fileperms("{$this->dir}/passes/" . sha1($pass['id'])) & 0777);
        self::assertFileDoesNotExist("{$this->dir}/passes/{$pass['id']}", 'the file is named after the SHA-1, like a session');
        self::assertNull($sessions->get($pass['id']), 'a pass is not a session');

        // One per session: opening again replaces it.
        $again = $passes->open($session);
        self::assertNull($passes->get($pass['id']));
        self::assertNotNull($passes->get($again['id']));
        self::assertSame(sha1($again['id']), $passes->ofSession(sha1($session))['key']);

        // Closed with its session's key.
        self::assertSame(1, $passes->close(sha1($session)));
        self::assertNull($passes->get($again['id']));
        self::assertNull($passes->ofSession(sha1($session)));
    }

    public function testPassEndsWithItsSessionOrItsTime(): void
    {
        $config = Config::fromArray($this->dir, ['origin' => 'https://cms.example.com', 'session_duration' => 3600, 'pass_duration' => 600]);
        $sessions = new Sessions($config);
        $passes = new Passes($config, $sessions);

        // The session ends (sign-out, session:end): the pass is worth nothing, and cleanup deletes its file.
        $session = $sessions->create('alice');
        $pass = $passes->open($session);
        $sessions->destroy($session);
        self::assertNull($passes->get($pass['id']));
        self::assertFileDoesNotExist("{$this->dir}/passes/" . sha1($pass['id']));

        // Expired: deleted by the cleanup Apache cannot do.
        $session = $sessions->create('bob');
        $pass = $passes->open($session);
        $other = $passes->open($sessions->create('carol'));
        $file = "{$this->dir}/passes/" . sha1($pass['id']);
        file_put_contents($file, json_encode(['user' => 'bob', 'session' => sha1($session), 'created' => 1, 'expires' => time() - 1]));
        self::assertSame(1, $passes->cleanup());
        self::assertFileDoesNotExist($file);
        self::assertNotNull($passes->get($other['id']));

        // Never past its session.
        $short = Config::fromArray($this->dir, ['origin' => 'https://cms.example.com', 'session_duration' => 60, 'pass_duration' => 600]);
        $shortSessions = new Sessions($short);
        self::assertLessThanOrEqual(time() + 60, (new Passes($short, $shortSessions))->open($shortSessions->create('dave'))['expires']);

        // A pass file pointing to something that is not a session file name.
        file_put_contents("{$this->dir}/passes/" . sha1('x'), json_encode(['user' => 'eve', 'session' => '../config.php', 'created' => 1, 'expires' => time() + 60]));
        self::assertNull($passes->get('x'), 'not an id');
        self::assertSame(2, $passes->cleanup(), 'carol and dave left; the malformed file deleted');
        foreach (['../config.php', str_repeat('A', 64), '', null] as $id) {
            self::assertNull($passes->get($id));
        }
    }

    public function testLoopbackLetsThroughWordPressCheckingItselfOnly(): void
    {
        $loopbacks = new Loopbacks($this->config);
        $time = 1765300000;
        $key = md5((string) $time);   // what WordPress uses after an update
        self::assertTrue($loopbacks->open($key, (string) $time, 30));
        self::assertSame(0711, fileperms("{$this->dir}/loopbacks") & 0777);
        self::assertSame(0600, fileperms("{$this->dir}/loopbacks/" . sha1($key)) & 0777);
        self::assertStringNotContainsString((string) $time, (string) file_get_contents("{$this->dir}/loopbacks/" . sha1($key)), 'the nonce is stored hashed');

        $request = ['REQUEST_METHOD' => 'GET', 'REMOTE_ADDR' => '109.234.161.178', 'SERVER_ADDR' => '109.234.161.178',
            'REQUEST_URI' => "/?wp_scrape_key=$key&wp_scrape_nonce=$time", 'QUERY_STRING' => "wp_scrape_key=$key&wp_scrape_nonce=$time"];
        self::assertTrue($loopbacks->allows($request));
        self::assertTrue($loopbacks->allows($request), 'WordPress may ask twice with the same key (the file editor does)');

        $refused = [
            'another nonce' => ['QUERY_STRING' => "wp_scrape_key=$key&wp_scrape_nonce=" . ($time + 1)],
            'another key' => ['QUERY_STRING' => 'wp_scrape_key=' . md5('x') . "&wp_scrape_nonce=$time"],
            'one more parameter' => ['QUERY_STRING' => "wp_scrape_key=$key&wp_scrape_nonce=$time&rest_route=/wp/v2/users"],
            'parameters in another order' => ['QUERY_STRING' => "wp_scrape_nonce=$time&wp_scrape_key=$key"],
            'from another address' => ['REMOTE_ADDR' => '203.0.113.9'],
            'no address' => ['REMOTE_ADDR' => '', 'SERVER_ADDR' => ''],
            'a POST' => ['REQUEST_METHOD' => 'POST'],
            'another page' => ['REQUEST_URI' => "/wp-admin/?wp_scrape_key=$key&wp_scrape_nonce=$time"],
        ];
        foreach ($refused as $what => $change) {
            self::assertFalse($loopbacks->allows($change + $request), $what);
        }

        // WordPress deletes the transient once it has its answer.
        $loopbacks->close($key);
        self::assertFalse($loopbacks->allows($request));

        // Expiry: never past a minute, whatever the transient says; cron deletes the expired and what is not a key.
        self::assertTrue($loopbacks->open($key, (string) $time, 86400));
        $file = "{$this->dir}/loopbacks/" . sha1($key);
        self::assertLessThanOrEqual(time() + 60, json_decode((string) file_get_contents($file), true)['expires']);
        file_put_contents($file, json_encode(['nonce' => hash('sha256', (string) $time), 'expires' => time() - 1]));
        file_put_contents("{$this->dir}/loopbacks/stray", 'x');
        self::assertTrue($loopbacks->open(md5('other'), '42', 30));
        self::assertSame(1, $loopbacks->cleanup());
        self::assertFileDoesNotExist($file);
        self::assertFileDoesNotExist("{$this->dir}/loopbacks/stray");
        self::assertFalse($loopbacks->allows($request));

        // Only what WordPress writes: a 32-character hex key and a number.
        self::assertFalse($loopbacks->open('../config', '1', 30));
        self::assertFalse($loopbacks->open($key, 'abc', 30));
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

    public function testBackupMethodIsNeverReplaced(): void
    {
        $users = new Users($this->config);
        $users->add('alice', 'Alice');
        self::assertTrue($users->setFallback('alice', 'hash-1', 'SECRET1'));
        self::assertFalse($users->setFallback('alice', 'hash-2', 'SECRET2'), 'a session must not be able to replace it');
        self::assertSame('SECRET1', $users->find('alice')['totp_secret']);
        $users->setPasswordHash('alice', 'hash-3');
        self::assertSame('hash-3', $users->find('alice')['password_hash']);
        self::assertTrue($users->removeFallback('alice'));
        self::assertFalse($users->removeFallback('alice'));
        self::assertArrayNotHasKey('password_hash', $users->find('alice'));
        self::assertTrue($users->setFallback('alice', 'hash-2', 'SECRET2'));
    }

    public function testPasskeyLabelHasNoControlCharacters(): void
    {
        $users = new Users($this->config);
        $users->add('alice', 'Alice');
        $users->addPasskey('alice', Encoding::base64UrlEncode('cred'), 'PEM', 0, "\x1b]0;title\x07 lap\x1b[2Jtop\u{202e}\n");
        self::assertSame(']0;title lap[2Jtop', $users->find('alice')['passkeys'][0]['label']);
    }

    public function testPendingCeremoniesHaveACeilingAndExpireByFileDate(): void
    {
        $ceremonies = new Ceremonies($this->config);
        $id = $ceremonies->start('login', ['challenge' => 'x']);
        self::assertIsString($id);
        $file = $this->config->dataDir . "/ceremonies/$id";
        self::assertGreaterThan(time() + 200, filemtime($file));
        touch($file, time() - 1);
        clearstatcache();
        $ceremonies->start('login', ['challenge' => 'y']);
        self::assertFileDoesNotExist($file);
    }

    public function testRateLimiter(): void
    {
        $limiter = new RateLimiter($this->config);
        $key = $limiter->ipKey('203.0.113.7');
        self::assertStringNotContainsString('203.0.113.7', $key);
        self::assertNotSame($key, $limiter->ipKey('203.0.113.8'));
        self::assertNotSame($key, $limiter->ipKey('203.0.113.7', 'ask'));
        // An IPv6 subscriber has a whole /64: counted as one. IPv4 written as IPv6 stays one address.
        self::assertSame($limiter->ipKey('2001:db8:1:2::1'), $limiter->ipKey('2001:db8:1:2:ffff::9'));
        self::assertNotSame($limiter->ipKey('2001:db8:1:2::1'), $limiter->ipKey('2001:db8:1:3::1'));
        self::assertNotSame($limiter->ipKey('::ffff:203.0.113.7'), $limiter->ipKey('::ffff:203.0.113.8'));
        $other = new RateLimiter(Config::fromArray($this->config->dataDir, ['origin' => 'https://cms.example.com', 'secret' => 'another']));
        self::assertNotSame($key, $other->ipKey('203.0.113.7'), 'keyed: the address cannot be found back by trying them all');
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
