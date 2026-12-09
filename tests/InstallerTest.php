<?php

declare(strict_types=1);

namespace BackofficeGate\Tests;

use BackofficeGate\Config;
use BackofficeGate\Installer;
use PHPUnit\Framework\TestCase;

final class InstallerTest extends TestCase
{
    private function block(array $values = []): string
    {
        return Installer::htaccessBlock(Config::fromArray('/home/u/gate-data', $values + ['origin' => 'https://cms.example.com']));
    }

    public function testBlockGoesFirstAndKeepsTheRest(): void
    {
        $wordpress = "# BEGIN WordPress\nRewriteRule . /index.php [L]\n# END WordPress\n";
        $result = Installer::withBlock($wordpress, $this->block());
        self::assertStringStartsWith(Installer::BEGIN, $result);
        self::assertStringEndsWith($wordpress, $result);
    }

    public function testReinstallReplacesTheBlockAndMovesItFirst(): void
    {
        $old = "Options -Indexes\n" . $this->block(['site_name' => 'old']) . "# END WordPress\n";
        $result = Installer::withBlock($old, $this->block());
        self::assertSame(1, substr_count($result, Installer::BEGIN));
        self::assertStringStartsWith(Installer::BEGIN, $result);
        self::assertStringContainsString("Options -Indexes\n# END WordPress\n", $result);
        self::assertSame($result, Installer::withBlock($result, $this->block()));
    }

    public function testBlockContent(): void
    {
        $block = $this->block();
        self::assertStringContainsString(
            "RewriteCond expr \"%{HTTP_COOKIE} =~ /(?:^|;\\s*)__Host\\-gate=([a-f0-9]{64})(?:;|\$)/ && -f '/home/u/gate-data/sessions/' . sha1(\$1)\"",
            $block);
        self::assertStringContainsString("RewriteCond %{ENV:REDIRECT_GATE_OK} =1\nRewriteRule ^ - [E=GATE_OK:1]", $block);
        self::assertStringContainsString('RewriteCond %{REQUEST_URI} ^(?:/.*)$', $block);
        self::assertStringContainsString("RewriteCond %{REQUEST_URI} ^(?:/\\.well\\-known/.*)\$\nRewriteRule ^ - [E=GATE_PUBLIC:1]", $block);
        self::assertStringNotContainsString('REDIRECT_GATE_PUBLIC', $block, 'a public path must not reach the front controller without a session');
        self::assertStringContainsString("RewriteEngine On\n", $block);
        // The decision once more in an <If> section, which a directory's own .htaccess cannot drop.
        self::assertStringContainsString("<If \"%{REQUEST_URI} !~ m#^/__gate/# && %{REQUEST_URI} !~ m#^(?:/\\.well\\-known/.*)\$# && %{REQUEST_URI} =~ m#^(?:/.*)\$#"
            . " && reqenv('REDIRECT_GATE_OK') != '1' && !(%{HTTP_COOKIE} =~ /(?:^|;\\s*)__Host\\-gate=([a-f0-9]{64})(?:;|\$)/"
            . " && -f '/home/u/gate-data/sessions/' . sha1(\$1))"
            . " && !(%{HTTP_COOKIE} =~ /(?:^|;\\s*)__Host\\-gate\\-x=([a-f0-9]{64})(?:;|\$)/"
            . " && -f '/home/u/gate-data/passes/' . sha1(\$1))\">\n    RewriteEngine On\n", $block);
        // A pass: its own cookie and directory, in the rules too.
        self::assertStringContainsString(
            "RewriteCond expr \"%{HTTP_COOKIE} =~ /(?:^|;\\s*)__Host\\-gate\\-x=([a-f0-9]{64})(?:;|\$)/ && -f '/home/u/gate-data/passes/' . sha1(\$1)\"\nRewriteRule ^ - [E=GATE_OK:1]",
            $block);
        self::assertStringContainsString("RewriteCond %{REQUEST_URI} [[:cntrl:]]\nRewriteRule ^ - [F]\n", $block);
        self::assertStringContainsString('RewriteRule ^ /__gate/login.php?next=%{REQUEST_URI} [R=302,L,QSD]', $block);
        self::assertStringContainsString("RewriteCond %{ENV:GATE_OK} !=1\nRewriteCond %{ENV:GATE_PUBLIC} !=1\n", $block);
        self::assertStringContainsString("<IfModule !mod_rewrite.c>\n    Require all denied", $block);
        self::assertStringNotContainsString('[L]', str_replace('[R=302,L,QSD]', '', $block), 'a valid session must not stop the rules that follow');
    }

    public function testLoopbackRuleForWordPressOnly(): void
    {
        self::assertStringNotContainsString('wp_scrape_key', $this->block(), 'not for other applications');
        $block = Installer::htaccessBlock(Config::fromArray('/home/u/gate-data', ['origin' => 'https://cms.example.com', 'profile' => 'wordpress']));
        $loopback = "%{QUERY_STRING} =~ /^wp_scrape_key=([a-f0-9]{32})&wp_scrape_nonce=[0-9]{1,20}\$/"
            . " && -f '/home/u/gate-data/loopbacks/' . sha1(\$1)";
        self::assertStringContainsString("RewriteCond %{REQUEST_METHOD} =GET\nRewriteCond %{REQUEST_URI} =/\n"
            . "RewriteCond %{REMOTE_ADDR}#%{SERVER_ADDR} ^([^#]+)#\\1\$\n"
            . "RewriteCond expr \"$loopback\"\nRewriteRule ^ - [E=GATE_OK:1]\n", $block);
        self::assertStringNotContainsString('%{SERVER_ADDR} &&', $block, 'Apache expressions have no SERVER_ADDR: the whole .htaccess would fail');
        self::assertStringContainsString(" && !(%{REQUEST_METHOD} == 'GET' && %{REQUEST_URI} == '/' && $loopback)\">", $block, 'in the <If> section too');
        self::assertLessThan(strpos($block, 'R=302'), strpos($block, 'wp_scrape_key'));
    }

    public function testTokenRules(): void
    {
        $key = sha1('bgt_x');
        $block = Installer::htaccessBlock(Config::fromArray('/home/u/gate-data', ['origin' => 'https://cms.example.com']),
            [['key' => $key, 'name' => 'agent', 'paths' => ['/wp-json/*'], 'methods' => ['GET', 'HEAD']]]);
        self::assertStringContainsString(
            "RewriteCond expr \"req('X-Gate-Token') =~ /^bgt_[A-Za-z0-9_-]{43}\$/ && sha1(req('X-Gate-Token')) == '$key' && -f '/home/u/gate-data/tokens/$key'\"\n"
            . "RewriteCond %{REQUEST_METHOD} ^(?:GET|HEAD)\$\n"
            . "RewriteCond %{REQUEST_URI} ^(?:/wp\\-json/.*)\$\n"
            . "RewriteCond %{HTTP:X-HTTP-Method-Override} ^\$\n"
            . "RewriteCond %{HTTP:X-HTTP-Method} ^\$\n"
            . "RewriteCond %{HTTP:X-Method-Override} ^\$\n"
            . 'RewriteRule ^ - [E=GATE_OK:1]',
            $block);
        self::assertLessThan(strpos($block, 'R=302'), strpos($block, "Token \"agent\""), 'token rules come before the redirect');
    }

    public function testRefusesMalformedTokenFilesAndDataPaths(): void
    {
        $config = Config::fromArray('/home/u/gate-data', ['origin' => 'https://cms.example.com']);
        $good = ['key' => sha1('x'), 'name' => 'agent', 'paths' => ['/*'], 'methods' => ['GET']];
        foreach ([['key' => '../x'] + $good, ['name' => "a\nb"] + $good, ['methods' => ['GET|.*']] + $good,
                     ['paths' => ['/a$']] + $good] as $token) {
            try {
                Installer::htaccessBlock($config, [$token]);
                self::fail('accepted: ' . json_encode($token));
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
        $this->expectException(\InvalidArgumentException::class);
        Installer::htaccessBlock(Config::fromArray("/home/u/it's", ['origin' => 'https://cms.example.com']));
    }

    public function testWpConfigLineFirstAndConstants(): void
    {
        $wpConfig = "<?php\n/** The base configuration for WordPress */\ndefine( 'DB_NAME', 'wp' );\ndefine('WP_CACHE', true); // Added by a cache plugin\n\$table_prefix = 'wp_';\n";
        $result = Installer::wpConfigWithGate($wpConfig, '/home/u/gate-data/prepend.php');
        $lines = explode("\n", $result);
        self::assertSame('<?php', $lines[0]);
        self::assertSame("require_once '/home/u/gate-data/prepend.php'; // backoffice-gate: lock 2 (bin/gate install): keep it first", $lines[1]);
        self::assertStringContainsString("define( 'WP_CACHE', false ); // backoffice-gate", $result);
        self::assertStringNotContainsString("define('WP_CACHE', true)", $result);
        self::assertStringContainsString("define( 'DISABLE_WP_CRON', true ); // backoffice-gate", $result);
        self::assertStringContainsString("define( 'DB_NAME', 'wp' );\n", $result);
        self::assertSame($result, Installer::wpConfigWithGate($result, '/home/u/gate-data/prepend.php'), 'idempotent');

        $moved = Installer::wpConfigWithGate("<?php\ndefine('A', 1);\n" . $lines[1] . "\n", '/new/prepend.php');
        self::assertSame(1, substr_count($moved, 'lock 2'));
        self::assertStringStartsWith("<?php\nrequire_once '/new/prepend.php';", $moved);
    }

    public function testWpConfigMustStartWithPhp(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Installer::wpConfigWithGate("\n<?php\n", '/p.php');
    }

    public function testHttpUsesAPlainCookieName(): void
    {
        self::assertStringContainsString(';\s*)gate=(', $this->block(['origin' => 'http://localhost:8081']));
    }

    public function testRefusesPatternsThatWouldInjectApacheSyntax(): void
    {
        foreach (["/a b", "/a\nRewriteRule", '/a$', '/a(b)', 'relative', '/a"b'] as $pattern) {
            try {
                $this->block(['public' => [$pattern]]);
                self::fail('accepted: ' . json_encode($pattern));
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }
}
