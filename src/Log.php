<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * One line per event in <data>/gate.log (mode 0600): date, event, person, IP address as a keyed hash.
 * Past 1 MiB the file becomes gate.log.1 (the previous one is dropped): nobody can fill the disk through it.
 */
final class Log
{
    public function __construct(private readonly Config $config)
    {
    }

    public function write(string $event, string $user = '-', string $ip = ''): void
    {
        $file = $this->config->dataDir . '/gate.log';
        $ipHash = $ip !== '' ? substr(hash_hmac('sha256', $ip, $this->config->secret()), 0, 12) : '-';
        if (@filesize($file) > 1048576) {
            @rename($file, "$file.1");
        }
        $line = sprintf("%s %s user=%s ip=%s\n", date('c'), $event, $user, $ipHash);
        $new = !is_file($file);
        file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
        if ($new) {
            chmod($file, 0600);
        }
    }
}
