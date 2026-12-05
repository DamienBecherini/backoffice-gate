<?php

/**
 * Autoloader for the gate's own classes only, used by locks 2 and 3 (prepend, wp-config.php line, must-use plugin).
 * Composer's autoloader is not loaded there: it would also register the gate's libraries (passkeys, TOTP, QR codes)
 * inside the application, where a plugin may ship other versions of them.
 */

declare(strict_types=1);

spl_autoload_register(static function (string $class): void {
    if (str_starts_with($class, 'BackofficeGate\\')) {
        $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, strlen('BackofficeGate\\'))) . '.php';
        if (is_file($file)) {
            require $file;
        }
    }
});
