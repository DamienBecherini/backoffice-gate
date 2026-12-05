<?php

declare(strict_types=1);

namespace BackofficeGate;

/** One line per event in <data>/gate.log (mode 0600): date, event, person, hashed IP address. */
final class Log
{
    public function __construct(private readonly Config $config)
    {
    }

    public function write(string $event, string $user = '-', string $ip = ''): void
    {
        $file = $this->config->dataDir . '/gate.log';
        $ipHash = $ip !== '' ? substr(hash('sha256', $ip), 0, 12) : '-';
        $line = sprintf("%s %s user=%s ip=%s\n", date('c'), $event, $user, $ipHash);
        $new = !is_file($file);
        file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
        if ($new) {
            chmod($file, 0600);
        }
    }
}
