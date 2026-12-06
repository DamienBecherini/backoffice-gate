<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * Texts shown to people (pages, API messages, the WordPress must-use plugin). The English text is the key; a catalogue
 * lang/<code>.php returns ['English text' => 'translation']. Missing translations fall back to English.
 * Placeholders are words starting with a colon (`:n`), replaced with strtr().
 */
final class I18n
{
    /** @var array<string, array<string, string>> */
    private static array $catalogues = [];

    public function __construct(private readonly string $lang)
    {
    }

    public static function forConfig(Config $config): self
    {
        return new self((string) $config->get('lang'));
    }

    public function lang(): string
    {
        return self::catalogue($this->lang) !== [] ? $this->lang : 'en';
    }

    /** @param array<string, string|int> $vars */
    public function t(string $text, array $vars = []): string
    {
        $translated = self::catalogue($this->lang)[$text] ?? $text;
        return $vars === [] ? $translated : strtr($translated, array_map('strval', $vars));
    }

    /**
     * @param list<string> $texts
     * @return array<string, string> English → translation, for gate.js
     */
    public function table(array $texts): array
    {
        $table = [];
        foreach ($texts as $text) {
            $table[$text] = $this->t($text);
        }
        return $table;
    }

    /** @return array<string, string> */
    private static function catalogue(string $lang): array
    {
        if (preg_match('/\A[a-z]{2}\z/', $lang) !== 1 || $lang === 'en') {
            return [];
        }
        if (!isset(self::$catalogues[$lang])) {
            $file = dirname(__DIR__) . "/lang/$lang.php";
            $catalogue = is_file($file) ? require $file : [];
            self::$catalogues[$lang] = is_array($catalogue) ? $catalogue : [];
        }
        return self::$catalogues[$lang];
    }
}
