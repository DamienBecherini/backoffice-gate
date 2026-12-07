<?php

declare(strict_types=1);

namespace BackofficeGate;

/** The gate's two HTML pages. They carry no secret: gate.js does the work through the API. */
final class Pages
{
    /** Texts gate.js shows; their translations are handed to it in a data attribute (no inline script: CSP). */
    private const SCRIPT_TEXTS = [
        'Unexpected answer from the server.',
        'Error :n',
        'Cancelled, or no passkey for this site on this device.',
        'Waiting for your passkey…',
        'This link is incomplete. Open the full link you received.',
        'Follow the instructions of your device…',
        'This device already has a passkey for this account: confirm with it to continue.',
    ];

    /**
     * The name password managers save the backup password under. The back office behind the gate has its own sign-in
     * on the same address, often with the same user name: under that name alone, the browser would replace one
     * password with the other (it happened: the password of WordPress replaced by the gate's).
     */
    private const MANAGER_NAME = ':name (gate)';

    private readonly I18n $i18n;

    public function __construct(private readonly Config $config)
    {
        $this->i18n = I18n::forConfig($config);
    }

    public function login(): never
    {
        $next = Paths::safeNext($_GET['next'] ?? '/');
        $signedIn = (new Sessions($this->config))->get($_COOKIE[$this->config->cookieName()] ?? null);
        $this->render('login', $this->t('Sign in'), $signedIn !== null ? <<<HTML
            <p>{$this->t('You are signed in as :user.', [':user' => '<strong>' . $this->e($signedIn['user']) . '</strong>'], false)}</p>
            <p><a class="button" href="{$this->e($next)}">{$this->t('Continue')}</a></p>
            {$this->backupOffer($signedIn['user'])}
            <p><button type="button" class="link" id="logout">{$this->t('Sign out')}</button></p>
            <p class="message" role="status"></p>
            HTML : <<<HTML
            <p><button type="button" id="passkey-login">{$this->t('Sign in with a passkey')}</button></p>
            <details id="passkey-named">
                <summary>{$this->t('My passkey is not offered')}</summary>
                <form>
                    <p class="small">{$this->t('Some browsers (Firefox on Android, for one) keep a passkey that the device finds only when the site names you.')}</p>
                    <label>{$this->t('User name')} <input name="user" autocomplete="username" autocapitalize="none" spellcheck="false" required></label>
                    <button>{$this->t('Sign in with my passkey')}</button>
                </form>
            </details>
            <details>
                <summary>{$this->t('Other method: password and code')}</summary>
                <form id="fallback-login">
                    <label>{$this->t('User name')} <input name="user" autocomplete="username" autocapitalize="none" spellcheck="false" required></label>
                    <label>{$this->t('Password')} <input name="password" type="password" autocomplete="current-password" required></label>
                    <label>{$this->t('Code from the authenticator app')} <input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required></label>
                    <button>{$this->t('Sign in')}</button>
                </form>
            </details>
            <p class="message" role="status"></p>
            HTML, ['next' => $next, 'manager' => $this->i18n->t(self::MANAGER_NAME)]);
    }

    /** Link to set up the backup method, for a signed-in person who has none. */
    private function backupOffer(string $user): string
    {
        if (isset((new Users($this->config))->find($user)['totp_secret'])) {
            return '';
        }
        return '<p>' . $this->t('You have no backup method: if you lose this device, you will need a new link.') . '<br>'
            . '<a href="/__gate/enroll.php#backup">' . $this->t('Set up a backup method (password and code)') . '</a></p>';
    }

    public function enroll(): never
    {
        $this->render('enroll', $this->t('Create your passkey'), <<<HTML
            <section id="step-passkey">
                <p>{$this->t('A passkey replaces passwords: your phone or computer unlocks it with your fingerprint, your face or its PIN.')}</p>
                <p class="small">{$this->t('Your browser may show its own screens, for example Google Password Manager asking for your phone\'s screen lock the first time on a computer: that is expected, the code stays with Google and your device.')}</p>
                <label>{$this->t('Name of this device (optional)')} <input id="label" maxlength="60" placeholder="{$this->t('e.g. work laptop')}"></label>
                <p><button type="button" id="passkey-create">{$this->t('Create my passkey')}</button></p>
            </section>
            <section id="step-confirm" hidden>
                <p>{$this->t('To add a backup method, confirm with your passkey first.')}</p>
                <p><button type="button" id="passkey-confirm">{$this->t('Confirm with my passkey')}</button></p>
            </section>
            <section id="step-fallback" hidden>
                <p id="passkey-done"><strong>{$this->t('Passkey created, you are signed in.')}</strong></p>
                <p>{$this->t('Recommended: a backup method, if you ever lose this device. Scan this code with an authenticator app, then choose a password.')}</p>
                <img id="qr" alt="{$this->t('QR code for the authenticator app')}">
                <p class="small">{$this->t('Or type this key in the app:')} <code id="secret"></code></p>
                <form id="fallback-setup">
                    <input class="for-password-manager" type="text" autocomplete="username" tabindex="-1" aria-hidden="true" readonly>
                    <label>{$this->t('Password (:n characters at least)', [':n' => '<span id="min-password">12</span>'], false)} <input name="password" type="password" autocomplete="new-password" required></label>
                    <label>{$this->t('Code shown by the app')} <input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required></label>
                    <button>{$this->t('Save the backup method')}</button>
                </form>
                <p><a href="/">{$this->t('Skip and continue')}</a></p>
                <p class="small">{$this->t('You can set it up later: the sign-in page offers it after each sign-in.')}</p>
            </section>
            <section id="step-done" hidden>
                <p><strong>{$this->t('All set.')}</strong></p>
                <p><a class="button" href="/">{$this->t('Continue')}</a></p>
            </section>
            <p class="message" role="status"></p>
            HTML, ['manager' => $this->i18n->t(self::MANAGER_NAME)]);
    }

    /** @param array<string, string> $data */
    private function render(string $page, string $title, string $body, array $data = []): never
    {
        Http::pageHeaders();
        $site = $this->e((string) $this->config->get('site_name'));
        $data['i18n'] = (string) json_encode($this->i18n->table(self::SCRIPT_TEXTS), JSON_UNESCAPED_UNICODE);
        $attributes = '';
        foreach ($data as $key => $value) {
            $attributes .= " data-$key=\"{$this->e($value)}\"";
        }
        $lang = $this->i18n->lang();
        echo <<<HTML
            <!DOCTYPE html>
            <html lang="$lang">
            <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <meta name="robots" content="noindex, nofollow">
            <title>$title · $site</title>
            <link rel="stylesheet" href="/__gate/gate.css">
            <script src="/__gate/gate.js" defer></script>
            </head>
            <body data-page="$page"$attributes>
            <main>
            <h1>$site</h1>
            <h2>$title</h2>
            $body
            </main>
            </body>
            </html>
            HTML;
        exit;
    }

    /**
     * Translated and escaped. With $escape false, the placeholders' values are inserted as given (HTML built here) and
     * only the translated text around them is escaped.
     * @param array<string, string> $vars
     */
    private function t(string $text, array $vars = [], bool $escape = true): string
    {
        if ($escape) {
            return $this->e($this->i18n->t($text, $vars));
        }
        return strtr($this->e($this->i18n->t($text)), $vars);
    }

    private function e(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
