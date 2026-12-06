<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * A JSON file read and changed under an exclusive lock, written atomically (temporary file, then rename), mode 0600.
 */
final class JsonStore
{
    public function __construct(private readonly string $file)
    {
    }

    /** @return array<mixed> */
    public function read(): array
    {
        $raw = @file_get_contents($this->file);
        $data = $raw === false ? [] : json_decode($raw, true);
        return is_array($data) ? $data : [];
    }

    /**
     * @template T
     * @param callable(array<mixed>&): T $change receives the data by reference
     * @return T
     */
    public function update(callable $change): mixed
    {
        $lockFile = $this->file . '.lock';
        $lock = fopen($lockFile, 'c');
        if ($lock !== false && (fileperms($lockFile) & 0777) !== 0600) {
            chmod($lockFile, 0600);
        }
        if ($lock === false || !flock($lock, LOCK_EX)) {
            throw new \RuntimeException("cannot lock {$this->file}");
        }
        try {
            $data = $this->read();
            $result = $change($data);
            $tmp = $this->file . '.' . bin2hex(random_bytes(6)) . '.tmp';
            $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
            if (file_put_contents($tmp, $json . "\n") === false) {
                throw new \RuntimeException("cannot write {$this->file}");
            }
            chmod($tmp, 0600);
            rename($tmp, $this->file);
            return $result;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }
}
