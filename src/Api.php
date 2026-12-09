<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * JSON endpoints behind /__gate/api.php?action=…, called by gate.js. Binary WebAuthn fields travel as base64url.
 *
 * enroll-options, enroll-finish       first passkey, from a one-time enrollment link
 * login-options, login-finish         sign in with a passkey (with the enrollment token: also uses up that link;
 *                                     with a user name: for a device that finds its passkey only when it is named)
 * fallback-login                      sign in with password + TOTP code
 * fallback-finish                     set up password + TOTP
 * logout
 *
 * The backup method can only be set up with a step handed over right after a passkey was created or checked
 * (enroll-finish, or login-finish asked with `fallback`), and only when the person has none: a stolen session, or a
 * script injected into the application, cannot give itself a password and a code that would outlast the session.
 */
final class Api
{
    private const MIN_PASSWORD = 12;

    private readonly Sessions $sessions;
    private readonly Users $users;
    private readonly RateLimiter $limiter;
    private readonly Ceremonies $ceremonies;
    private readonly Log $log;
    private readonly string $ip;
    private readonly I18n $i18n;

    public function __construct(private readonly Config $config)
    {
        $this->sessions = new Sessions($config);
        $this->i18n = I18n::forConfig($config);
        $this->users = new Users($config);
        $this->limiter = new RateLimiter($config);
        $this->ceremonies = new Ceremonies($config);
        $this->log = new Log($config);
        $this->ip = Http::clientIp();
    }

    public function handle(string $action): never
    {
        if (!Http::isSameOriginJson($this->config)) {
            Http::json(['error' => $this->i18n->t('Bad request.')], 400);
        }
        $body = Http::jsonBody();
        match ($action) {
            'enroll-options' => $this->enrollOptions($body),
            'enroll-finish' => $this->enrollFinish($body),
            'login-options' => $this->loginOptions($body),
            'login-finish' => $this->loginFinish($body),
            'fallback-login' => $this->fallbackLogin($body),
            'fallback-finish' => $this->fallbackFinish($body),
            'logout' => $this->logout(),
            default => Http::json(['error' => $this->i18n->t('Unknown action.')], 404),
        };
    }

    /** @param array<string, mixed> $body */
    private function enrollOptions(array $body): never
    {
        $this->refuseIfBlocked();
        $name = $this->users->findByEnrollmentToken($body['token'] ?? null);
        if ($name === null) {
            $this->failure('enroll-bad-token');
            Http::json(['error' => $this->i18n->t('This link has been used or has expired. Ask for a new one.')], 403);
        }
        $this->countAsk();
        [$args, $challenge] = (new Passkeys($this->config))->creationOptions($name, $this->users->find($name));
        $ceremony = $this->ceremonies->start('enroll', ['user' => $name, 'challenge' => Encoding::base64UrlEncode($challenge)])
            ?? $this->tooMany();
        Http::json(['ceremony' => $ceremony, 'options' => $args, 'user' => $this->users->find($name)['display']]);
    }

    /** @param array<string, mixed> $body */
    private function enrollFinish(array $body): never
    {
        $this->refuseIfBlocked();
        $name = $this->users->findByEnrollmentToken($body['token'] ?? null);
        $ceremony = $this->ceremonies->take($body['ceremony'] ?? null, 'enroll');
        if ($name === null || $ceremony === null || $ceremony['user'] !== $name) {
            $this->failure('enroll-bad-ceremony');
            Http::json(['error' => $this->i18n->t('This step has expired. Reload the page.')], 403);
        }
        try {
            $passkey = (new Passkeys($this->config))->verifyCreation(
                $this->binary($body, 'clientDataJSON'),
                $this->binary($body, 'attestationObject'),
                (string) Encoding::base64UrlDecode($ceremony['challenge']),
            );
        } catch (\Throwable) {
            $this->failure('enroll-refused', $name);
            Http::json(['error' => $this->i18n->t('The passkey was not accepted.')], 400);
        }
        $label = is_string($body['label'] ?? null) ? trim($body['label']) : '';
        if (!$this->users->addPasskey($name, $passkey['id'], $passkey['public_key'], $passkey['counter'], $label, (string) $body['token'])) {
            $this->failure('enroll-bad-token');   // the link was used by another request meanwhile
            Http::json(['error' => $this->i18n->t('This link has been used or has expired. Ask for a new one.')], 403);
        }
        $this->signIn($name, 'enrolled');
        Http::json(['ok' => true] + $this->fallbackOffer($name));
    }

    /** @param array<string, mixed> $body */
    private function loginOptions(array $body): never
    {
        $this->refuseIfBlocked();
        $this->countAsk();
        [$args, $challenge] = (new Passkeys($this->config))->requestOptions($this->passkeysToName($body));
        $ceremony = $this->ceremonies->start('login', ['challenge' => Encoding::base64UrlEncode($challenge)]) ?? $this->tooMany();
        Http::json(['ceremony' => $ceremony, 'options' => $args]);
    }

    /**
     * The passkeys to name in the request. None by default: the device offers the passkeys it knows for the site, and
     * nobody types a name. But some devices keep a passkey they find only when the site names it (Firefox on Android,
     * on some phones, whatever the site asked for at creation): for them the page can give a user name.
     *
     * A name typed by anyone must not tell which names exist: a name without passkeys gets an identifier too, always
     * the same for that name. (A person with several passkeys still gets several: see the threat model.)
     *
     * @param array<string, mixed> $body
     * @return list<string> binary credential identifiers
     */
    private function passkeysToName(array $body): array
    {
        $ids = fn (string $name): array => array_values(array_filter(array_map(
            fn ($p) => (string) Encoding::base64UrlDecode((string) ($p['id'] ?? '')),
            $this->users->find($name)['passkeys'] ?? [],
        )));
        // The person is known already: an enrollment link reopened, or a session (backup method being set up).
        $known = $this->users->findByEnrollmentToken($body['token'] ?? null)
            ?? ($this->sessions->get($_COOKIE[$this->config->cookieName()] ?? null)['user'] ?? null);
        if ($known !== null) {
            return $ids($known);
        }
        $name = $body['user'] ?? null;
        if (!Users::isValidName($name)) {
            return [];
        }
        return $ids($name) ?: [hash_hmac('sha256', "no-passkey:$name", $this->config->secret(), true)];
    }

    /** @param array<string, mixed> $body */
    private function loginFinish(array $body): never
    {
        $this->refuseIfBlocked();
        $ceremony = $this->ceremonies->take($body['ceremony'] ?? null, 'login');
        $found = is_string($body['id'] ?? null) ? $this->users->findPasskey($body['id']) : null;
        if ($ceremony === null || $found === null) {
            $this->failure('login-unknown');
            Http::json(['error' => $this->i18n->t('This passkey is not registered here.')], 403);
        }
        [$name, $passkey] = $found;
        $handle = $body['userHandle'] ?? null;
        if (is_string($handle) && $handle !== '' && !hash_equals((string) $this->users->find($name)['handle'], $handle)) {
            $this->failure('login-handle-mismatch', $name);
            Http::json(['error' => $this->i18n->t('This passkey is not registered here.')], 403);
        }
        try {
            $counter = (new Passkeys($this->config))->verifyAssertion(
                $this->binary($body, 'clientDataJSON'),
                $this->binary($body, 'authenticatorData'),
                $this->binary($body, 'signature'),
                (string) $passkey['public_key'],
                (string) Encoding::base64UrlDecode($ceremony['challenge']),
                (int) $passkey['counter'],
            );
        } catch (\Throwable) {
            $this->failure('login-refused', $name);
            Http::json(['error' => $this->i18n->t('The passkey was not accepted.')], 403);
        }
        $this->users->passkeyUsed($name, (string) $passkey['id'], $counter);
        // From the enrollment page, when the device already had a passkey for this person: the link is used up.
        if (isset($body['token']) && $this->users->findByEnrollmentToken($body['token']) === $name) {
            $this->users->endEnrollment($name);
            $this->log->write('enrollment-existing-passkey', $name);
        }
        $this->signIn($name, 'login-passkey');
        // 'backup': whether the person has a backup method. Without one, the sign-in page shows itself again, to offer it.
        Http::json(['ok' => true, 'next' => Paths::safeNext($body['next'] ?? '/'),
            'backup' => isset($this->users->find($name)['totp_secret'])]
            + (($body['fallback'] ?? false) === true ? $this->fallbackOffer($name) : []));
    }

    /** @param array<string, mixed> $body */
    private function fallbackLogin(array $body): never
    {
        $this->refuseIfBlocked(true);
        $name = $body['user'] ?? null;
        // Counted per name whether the account exists or not, and the same answers either way: nothing here tells
        // which names exist.
        $userKey = Users::isValidName($name) ? "user:$name" : null;
        $user = $userKey !== null ? $this->users->find($name) : null;
        if ($userKey !== null && $this->limiter->blocked($userKey)) {
            $this->log->write('fallback-blocked', $user !== null ? $name : '-', $this->ip);
            Http::json(['error' => $this->i18n->t('Too many attempts. Try again later.')], 429);
        }
        $hash = is_string($user['password_hash'] ?? null) ? $user['password_hash'] : null;
        // Always run password_verify, at the same cost, so a missing account takes as long as a wrong password.
        $passwordOk = password_verify((string) ($body['password'] ?? ''), $hash ?? $this->dummyHash());
        $slice = $hash !== null && $passwordOk ? (new Totp($this->config))->verify((string) $user['totp_secret'], $body['code'] ?? null) : null;
        if ($slice === null || !$this->users->useTotpSlice($name, $slice)) {
            $this->failure('fallback-refused', $user !== null ? $name : '-', $userKey, true);
            Http::json(['error' => $this->i18n->t('Sign-in failed.')], 403);
        }
        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
            $this->users->setPasswordHash($name, password_hash((string) $body['password'], PASSWORD_DEFAULT));
        }
        $this->signIn($name, 'login-fallback');
        Http::json(['ok' => true, 'next' => Paths::safeNext($body['next'] ?? '/')]);
    }

    /**
     * What the page needs to set up the backup method, for a person who has none: called only right after their
     * passkey was created or checked.
     *
     * @return array{fallback?: array{ceremony: string, qr: string, secret: string, minPassword: int, user: string}}
     */
    private function fallbackOffer(string $name): array
    {
        if (isset($this->users->find($name)['totp_secret'])) {
            return [];
        }
        $totp = new Totp($this->config);
        $secret = $totp->newSecret();
        $ceremony = $this->ceremonies->start('fallback', ['user' => $name, 'secret' => $secret]);
        if ($ceremony === null) {
            return [];
        }
        return ['fallback' => [
            'ceremony' => $ceremony,
            'qr' => $totp->qrCode($name . '@' . $this->config->rpId(), $secret),
            'secret' => $secret,
            'minPassword' => self::MIN_PASSWORD,
            'user' => $name,
        ]];
    }

    /** @param array<string, mixed> $body */
    private function fallbackFinish(array $body): never
    {
        $session = $this->requireSession();
        $expired = fn () => Http::json(['error' => $this->i18n->t(
            'This step has expired. Delete the entry added to your authenticator app, then start again from the sign-in page.')], 403);
        $ceremony = $this->ceremonies->peek($body['ceremony'] ?? null, 'fallback');
        if ($ceremony === null || $ceremony['user'] !== $session['user']) {
            $expired();
        }
        $password = $body['password'] ?? null;
        if (!is_string($password) || mb_strlen($password) < self::MIN_PASSWORD) {
            Http::json(['error' => $this->i18n->t('The password needs at least :n characters.', [':n' => self::MIN_PASSWORD])], 400);
        }
        $slice = (new Totp($this->config))->verify((string) $ceremony['secret'], $body['code'] ?? null);
        if ($slice === null) {
            Http::json(['error' => $this->i18n->t('Wrong code. Check the time of your phone.')], 400);
        }
        if ($this->ceremonies->take($body['ceremony'], 'fallback') === null) {
            $expired();  // used by another request meanwhile
        }
        if (!$this->users->setFallback($session['user'], password_hash($password, PASSWORD_DEFAULT), (string) $ceremony['secret'])) {
            $expired();  // a backup method exists already: never replaced from the web
        }
        $this->users->useTotpSlice($session['user'], $slice);
        $this->log->write('fallback-set', $session['user'], $this->ip);
        Http::json(['ok' => true]);
    }

    private function logout(): never
    {
        $cookie = $_COOKIE[$this->config->cookieName()] ?? null;
        $session = $this->sessions->get($cookie);
        if ($session !== null) {
            (new Passes($this->config, $this->sessions))->close($session['key']);
        }
        $this->sessions->destroy($cookie);
        Http::clearSessionCookie($this->config);
        $this->log->write('logout', $session['user'] ?? '-', $this->ip);
        Http::json(['ok' => true]);
    }

    private function signIn(string $name, string $event): void
    {
        Http::setSessionCookie($this->config, $this->sessions->create($name));
        $this->log->write($event, $name, $this->ip);
    }

    /** @return array{id: string, user: string, created: int, expires: int} */
    private function requireSession(): array
    {
        $session = $this->sessions->get($_COOKIE[$this->config->cookieName()] ?? null);
        if ($session === null || $this->users->find($session['user']) === null) {
            Http::json(['error' => $this->i18n->t('Sign in first.')], 401);
        }
        return $session;
    }

    /**
     * The limit over all addresses only stops what can be guessed (password and code): passkeys cannot, and anyone
     * could otherwise keep everybody out with a hundred failed attempts an hour.
     */
    private function refuseIfBlocked(bool $guessable = false): void
    {
        if ($this->limiter->blocked($this->limiter->ipKey($this->ip)) || ($guessable && $this->limiter->blocked('all'))) {
            $this->log->write('blocked', '-', $this->ip);
            Http::json(['error' => $this->i18n->t('Too many attempts. Try again later.')], 429);
        }
    }

    private function failure(string $event, string $user = '-', ?string $userKey = null, bool $guessable = false): void
    {
        $this->limiter->fail(...array_filter([$this->limiter->ipKey($this->ip), $guessable ? 'all' : null, $userKey]));
        $this->log->write($event, $user, $this->ip);
    }

    /** Each sign-in step opened leaves a file for a few minutes: an address may open 30 in 5 minutes. */
    private function countAsk(): void
    {
        $key = $this->limiter->ipKey($this->ip, 'ask');
        if ($this->limiter->blocked($key)) {
            $this->tooMany();
        }
        $this->limiter->fail($key);
    }

    private function tooMany(): never
    {
        Http::json(['error' => $this->i18n->t('Too many attempts. Try again later.')], 429);
    }

    /** A password hash nobody knows the password of, at today's cost, kept in the data directory. */
    private function dummyHash(): string
    {
        $file = $this->config->dataDir . '/dummy.hash';
        $hash = @file_get_contents($file);
        if (!is_string($hash) || $hash === '' || password_needs_rehash($hash, PASSWORD_DEFAULT)) {
            $hash = password_hash(bin2hex(random_bytes(32)), PASSWORD_DEFAULT);
            file_put_contents($file, $hash, LOCK_EX);
            chmod($file, 0600);
        }
        return $hash;
    }

    /** @param array<string, mixed> $body */
    private function binary(array $body, string $field): string
    {
        $value = Encoding::base64UrlDecode($body[$field] ?? null);
        if ($value === null || $value === '') {
            throw new \InvalidArgumentException("missing $field");
        }
        return $value;
    }
}
