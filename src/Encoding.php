<?php

declare(strict_types=1);

namespace BackofficeGate;

final class Encoding
{
    public static function base64UrlEncode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }

    /** Null when the input is not valid base64url. */
    public static function base64UrlDecode(mixed $text): ?string
    {
        if (!is_string($text) || preg_match('/\A[A-Za-z0-9_-]*\z/', $text) !== 1) {
            return null;
        }
        $binary = base64_decode(strtr($text, '-_', '+/'), true);
        return $binary === false ? null : $binary;
    }

    /** 256 random bits, base64url. */
    public static function randomToken(): string
    {
        return self::base64UrlEncode(random_bytes(32));
    }
}
