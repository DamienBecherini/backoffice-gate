<?php

declare(strict_types=1);

namespace BackofficeGate;

use ReportUri\Passkeys\WebAuthn;

/**
 * WebAuthn through report-uri/passkeys-php. Discoverable credentials (no user name to type) and user verification
 * required (fingerprint, face or PIN): a passkey is then two factors, the device and what unlocks it.
 */
final class Passkeys
{
    private const TIMEOUT = 120;

    private readonly WebAuthn $webAuthn;
    private readonly string $origin;

    public function __construct(Config $config)
    {
        $this->origin = $config->origin();
        $this->webAuthn = new WebAuthn((string) $config->get('site_name'), $config->rpId(), true);
    }

    /**
     * @param array<string, mixed> $user
     * @return array{0: mixed, 1: string} [options for navigator.credentials.create, challenge (binary)]
     */
    public function creationOptions(string $name, array $user): array
    {
        $exclude = array_map(fn ($p) => Encoding::base64UrlDecode($p['id']) ?? '', $user['passkeys'] ?? []);
        $args = $this->webAuthn->getCreateArgs(
            Encoding::base64UrlDecode($user['handle']),
            $name,
            (string) $user['display'],
            self::TIMEOUT,
            true,   // resident key: the passkey itself names the account
            true,   // user verification required
            null,
            $exclude,
        );
        return [$args, $this->webAuthn->getChallenge()->getBinaryString()];
    }

    /** @return array{id: string, public_key: string, counter: int} */
    public function verifyCreation(string $clientDataJson, string $attestationObject, string $challenge): array
    {
        $this->assertOrigin($clientDataJson);
        $data = $this->webAuthn->processCreate($clientDataJson, $attestationObject, $challenge, true, true);
        return [
            'id' => Encoding::base64UrlEncode($data->credentialId),
            'public_key' => $data->credentialPublicKey,
            'counter' => (int) ($data->signatureCounter ?? 0),
        ];
    }

    /**
     * The library accepts the relying party's host and its subdomains, as WebAuthn allows. The gate is one site: only
     * its own origin, so a page on a subdomain cannot stand in for it.
     */
    private function assertOrigin(string $clientDataJson): void
    {
        $data = json_decode($clientDataJson, true);
        if (!is_array($data) || !is_string($data['origin'] ?? null) || !hash_equals($this->origin, $data['origin'])) {
            throw new \RuntimeException('not the gate\'s origin');
        }
    }

    /**
     * @param list<string> $credentialIds passkeys to name (binary ids); none: the device offers those it knows for the site
     * @return array{0: mixed, 1: string} [options for navigator.credentials.get, challenge (binary)]
     */
    public function requestOptions(array $credentialIds = []): array
    {
        $args = $this->webAuthn->getGetArgs($credentialIds, self::TIMEOUT, true, true, true, true, true, true);
        return [$args, $this->webAuthn->getChallenge()->getBinaryString()];
    }

    /** Throws when the assertion is not valid. Returns the new signature counter. */
    public function verifyAssertion(
        string $clientDataJson,
        string $authenticatorData,
        string $signature,
        string $publicKeyPem,
        string $challenge,
        int $previousCounter,
    ): int {
        $this->assertOrigin($clientDataJson);
        $this->webAuthn->processGet(
            $clientDataJson, $authenticatorData, $signature, $publicKeyPem, $challenge,
            $previousCounter > 0 ? $previousCounter : null, true, true,
        );
        return (int) ($this->webAuthn->getSignatureCounter() ?? $previousCounter);
    }
}
