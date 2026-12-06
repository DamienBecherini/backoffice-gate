<?php

declare(strict_types=1);

namespace BackofficeGate\Tests;

use BackofficeGate\I18n;
use PHPUnit\Framework\TestCase;

final class I18nTest extends TestCase
{
    public function testFrenchAndFallback(): void
    {
        $fr = new I18n('fr');
        self::assertSame('fr', $fr->lang());
        self::assertSame('Connexion', $fr->t('Sign in'));
        self::assertSame('Le mot de passe doit contenir au moins 12 caractères.', $fr->t('The password needs at least :n characters.', [':n' => 12]));
        self::assertSame('Not in the catalogue', $fr->t('Not in the catalogue'));
    }

    public function testUnknownOrUnsafeLanguagesFallBackToEnglish(): void
    {
        foreach (['en', 'xx', '../fr', 'FR', ''] as $lang) {
            $i18n = new I18n($lang);
            self::assertSame('en', $i18n->lang(), $lang);
            self::assertSame('Sign in', $i18n->t('Sign in'));
        }
    }

    /** Every catalogue entry must match a text in the code, or it would never show (a typo, a text changed since). */
    public function testCatalogueKeysExistInTheCode(): void
    {
        $root = dirname(__DIR__);
        $code = '';
        foreach ([...glob("$root/src/*.php"), "$root/public/__gate/gate.js", "$root/profiles/wordpress/mu-plugin/backoffice-gate.php"] as $file) {
            $code .= file_get_contents($file);
        }
        foreach (array_keys(require "$root/lang/fr.php") as $key) {
            self::assertTrue(str_contains($code, "'$key'") || str_contains($code, "'" . str_replace("'", "\\'", $key) . "'"),
                "not in the code: $key");
        }
    }
}
