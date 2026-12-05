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
        self::assertStringContainsString('(?:^|;\s*)__Host\-gate=([a-f0-9]{64})(?:;|$)', $block);
        self::assertStringContainsString('RewriteCond "/home/u/gate-data/sessions/%1" -f', $block);
        self::assertStringContainsString('RewriteCond %{REQUEST_URI} ^(?:/.*)$', $block);
        self::assertStringContainsString('RewriteCond %{REQUEST_URI} !^(?:/\.well\-known/.*)$', $block);
        self::assertStringContainsString("<IfModule !mod_rewrite.c>\n    Require all denied", $block);
        self::assertStringNotContainsString('[L]', str_replace('[R=302,L,QSD]', '', $block), 'a valid session must not stop the rules that follow');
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
