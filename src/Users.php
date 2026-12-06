<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * People allowed through the gate, in <data>/users.json (mode 0600):
 *
 *   name → display, handle (WebAuthn user id, base64url), created,
 *          passkeys: [{id (base64url), public_key (PEM), counter, label, created, last_used}],
 *          password_hash, totp_secret, totp_last_slice   (fallback sign-in, optional)
 *          enrollment: {hash (sha256 of the one-time token), expires}   (pending enrollment link)
 */
final class Users
{
    private readonly JsonStore $store;

    public function __construct(private readonly Config $config)
    {
        $this->store = new JsonStore($config->dataDir . '/users.json');
    }

    public static function isValidName(mixed $name): bool
    {
        return is_string($name) && preg_match('/\A[a-z0-9][a-z0-9._-]{0,63}\z/i', $name) === 1;
    }

    /** @return array<string, array<string, mixed>> */
    public function all(): array
    {
        return $this->store->read()['users'] ?? [];
    }

    /** @return array<string, mixed>|null */
    public function find(string $name): ?array
    {
        return $this->all()[$name] ?? null;
    }

    /** Creates a person and returns the one-time enrollment token. */
    public function add(string $name, string $display): string
    {
        if (!self::isValidName($name)) {
            throw new \InvalidArgumentException('name: letters, digits, dot, dash, underscore; 64 characters at most');
        }
        $token = Encoding::randomToken();
        $this->store->update(function (array &$data) use ($name, $display, $token): void {
            if (isset($data['users'][$name])) {
                throw new \InvalidArgumentException("$name already exists");
            }
            $data['users'][$name] = [
                'display' => $display !== '' ? $display : $name,
                'handle' => Encoding::base64UrlEncode(random_bytes(32)),
                'created' => time(),
                'passkeys' => [],
                'enrollment' => $this->enrollment($token),
            ];
        });
        return $token;
    }

    /** New one-time enrollment link for an existing person (new device, lost passkey). Returns the token. */
    public function newEnrollment(string $name): string
    {
        $token = Encoding::randomToken();
        $this->store->update(function (array &$data) use ($name, $token): void {
            if (!isset($data['users'][$name])) {
                throw new \InvalidArgumentException("no such person: $name");
            }
            $data['users'][$name]['enrollment'] = $this->enrollment($token);
        });
        return $token;
    }

    public function remove(string $name): bool
    {
        return $this->store->update(function (array &$data) use ($name): bool {
            $found = isset($data['users'][$name]);
            unset($data['users'][$name]);
            return $found;
        });
    }

    /** Name of the person whose enrollment token this is, if it is still valid. */
    public function findByEnrollmentToken(mixed $token): ?string
    {
        if (!is_string($token) || $token === '') {
            return null;
        }
        $hash = hash('sha256', $token);
        foreach ($this->all() as $name => $user) {
            $enrollment = $user['enrollment'] ?? null;
            if (is_array($enrollment) && hash_equals((string) $enrollment['hash'], $hash)
                && (int) $enrollment['expires'] > time()) {
                return (string) $name;
            }
        }
        return null;
    }

    /**
     * Adds a passkey and uses up the enrollment link. With $enrollmentToken, only if that link is still the pending
     * one (checked under the lock: two requests cannot both use it); false otherwise.
     */
    public function addPasskey(string $name, string $credentialId, string $publicKeyPem, int $counter, string $label,
        ?string $enrollmentToken = null): bool
    {
        return $this->store->update(function (array &$data) use ($name, $credentialId, $publicKeyPem, $counter, $label, $enrollmentToken): bool {
            if (!isset($data['users'][$name])) {
                throw new \InvalidArgumentException("no such person: $name");
            }
            if ($enrollmentToken !== null) {
                $enrollment = $data['users'][$name]['enrollment'] ?? null;
                if (!is_array($enrollment) || !hash_equals((string) ($enrollment['hash'] ?? ''), hash('sha256', $enrollmentToken))
                    || (int) ($enrollment['expires'] ?? 0) <= time()) {
                    return false;
                }
            }
            $data['users'][$name]['passkeys'][] = [
                'id' => $credentialId,
                'public_key' => $publicKeyPem,
                'counter' => $counter,
                // Chosen by the person, shown in the administrator's terminal: no control or invisible characters.
                'label' => mb_substr(trim((string) preg_replace('/\p{C}+/u', '', $label)), 0, 60),
                'created' => time(),
                'last_used' => null,
            ];
            unset($data['users'][$name]['enrollment']);
            return true;
        });
    }

    /** Uses up a pending enrollment link (the device already had a passkey for this person). */
    public function endEnrollment(string $name): void
    {
        $this->store->update(function (array &$data) use ($name): void {
            unset($data['users'][$name]['enrollment']);
        });
    }

    /** @return array{0: string, 1: array<string, mixed>}|null [person name, passkey] */
    public function findPasskey(string $credentialId): ?array
    {
        foreach ($this->all() as $name => $user) {
            foreach ($user['passkeys'] ?? [] as $passkey) {
                if (hash_equals((string) $passkey['id'], $credentialId)) {
                    return [(string) $name, $passkey];
                }
            }
        }
        return null;
    }

    public function passkeyUsed(string $name, string $credentialId, int $counter): void
    {
        $this->store->update(function (array &$data) use ($name, $credentialId, $counter): void {
            foreach ($data['users'][$name]['passkeys'] ?? [] as $i => $passkey) {
                if ($passkey['id'] === $credentialId) {
                    $data['users'][$name]['passkeys'][$i]['counter'] = $counter;
                    $data['users'][$name]['passkeys'][$i]['last_used'] = time();
                }
            }
        });
    }

    /**
     * Sets the backup method, only when the person has none: it is never replaced from the web (a stolen session must
     * not become a lasting access). False when one exists; `fallback:remove` or `user:reset` clears it.
     */
    public function setFallback(string $name, string $passwordHash, string $totpSecret): bool
    {
        return $this->store->update(function (array &$data) use ($name, $passwordHash, $totpSecret): bool {
            if (!isset($data['users'][$name])) {
                throw new \InvalidArgumentException("no such person: $name");
            }
            if (isset($data['users'][$name]['totp_secret'])) {
                return false;
            }
            $data['users'][$name]['password_hash'] = $passwordHash;
            $data['users'][$name]['totp_secret'] = $totpSecret;
            $data['users'][$name]['totp_last_slice'] = 0;
            return true;
        });
    }

    /** Removes one passkey (1 = the first, as passkey:list numbers them). Returns its label, or null if none. */
    public function removePasskey(string $name, int $number): ?string
    {
        return $this->store->update(function (array &$data) use ($name, $number): ?string {
            $passkey = $data['users'][$name]['passkeys'][$number - 1] ?? null;
            if ($number < 1 || !is_array($passkey)) {
                return null;
            }
            array_splice($data['users'][$name]['passkeys'], $number - 1, 1);
            return (string) ($passkey['label'] ?? '');
        });
    }

    /** Lost device: removes every passkey and the backup method. False if the person does not exist. */
    public function resetCredentials(string $name): bool
    {
        return $this->store->update(function (array &$data) use ($name): bool {
            if (!isset($data['users'][$name])) {
                return false;
            }
            $data['users'][$name]['passkeys'] = [];
            unset($data['users'][$name]['password_hash'], $data['users'][$name]['totp_secret'], $data['users'][$name]['totp_last_slice']);
            return true;
        });
    }

    /** False when the person had no backup method (or does not exist). */
    public function removeFallback(string $name): bool
    {
        return $this->store->update(function (array &$data) use ($name): bool {
            $had = isset($data['users'][$name]['totp_secret']);
            unset($data['users'][$name]['password_hash'], $data['users'][$name]['totp_secret'], $data['users'][$name]['totp_last_slice']);
            return $had;
        });
    }

    /** A password hash made again at today's cost, after a successful sign-in. */
    public function setPasswordHash(string $name, string $passwordHash): void
    {
        $this->store->update(function (array &$data) use ($name, $passwordHash): void {
            if (isset($data['users'][$name]['password_hash'])) {
                $data['users'][$name]['password_hash'] = $passwordHash;
            }
        });
    }

    /**
     * Records the TOTP time slice just used. False if it was already used or older (replayed code).
     */
    public function useTotpSlice(string $name, int $slice): bool
    {
        return $this->store->update(function (array &$data) use ($name, $slice): bool {
            if ($slice <= (int) ($data['users'][$name]['totp_last_slice'] ?? 0)) {
                return false;
            }
            $data['users'][$name]['totp_last_slice'] = $slice;
            return true;
        });
    }

    /** @return array{hash: string, expires: int} */
    private function enrollment(string $token): array
    {
        return ['hash' => hash('sha256', $token), 'expires' => time() + (int) $this->config->get('enrollment_lifetime')];
    }
}
