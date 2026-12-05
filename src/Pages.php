<?php

declare(strict_types=1);

namespace BackofficeGate;

/** The gate's two HTML pages. They carry no secret: gate.js does the work through the API. */
final class Pages
{
    public function __construct(private readonly Config $config)
    {
    }

    public function login(): never
    {
        $next = Paths::safeNext($_GET['next'] ?? '/');
        $signedIn = (new Sessions($this->config))->get($_COOKIE[$this->config->cookieName()] ?? null);
        $this->render('login', 'Sign in', $signedIn !== null ? <<<HTML
            <p>You are signed in as <strong>{$this->e($signedIn['user'])}</strong>.</p>
            <p><a class="button" href="{$this->e($next)}">Continue</a></p>
            <p><button type="button" class="link" id="logout">Sign out</button></p>
            <p class="message" role="status"></p>
            HTML : <<<HTML
            <p><button type="button" id="passkey-login">Sign in with a passkey</button></p>
            <details>
                <summary>Other method: password and code</summary>
                <form id="fallback-login">
                    <label>User name <input name="user" autocomplete="username" required></label>
                    <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
                    <label>Code from the authenticator app <input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required></label>
                    <button>Sign in</button>
                </form>
            </details>
            <p class="message" role="status"></p>
            HTML, ['next' => $next]);
    }

    public function enroll(): never
    {
        $this->render('enroll', 'Create your passkey', <<<HTML
            <section id="step-passkey">
                <p>A passkey replaces passwords: your phone or computer unlocks it with your fingerprint, your face or its PIN.</p>
                <label>Name of this device (optional) <input id="label" maxlength="60" placeholder="e.g. work laptop"></label>
                <p><button type="button" id="passkey-create">Create my passkey</button></p>
            </section>
            <section id="step-fallback" hidden>
                <p><strong>Passkey created, you are signed in.</strong></p>
                <p>Recommended: a backup method, if you ever lose this device. Scan this code with an authenticator app, then choose a password.</p>
                <img id="qr" alt="QR code for the authenticator app">
                <p class="small">Or type this key in the app: <code id="secret"></code></p>
                <form id="fallback-setup">
                    <label>Password (<span id="min-password">12</span> characters at least) <input name="password" type="password" autocomplete="new-password" required></label>
                    <label>Code shown by the app <input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required></label>
                    <button>Save the backup method</button>
                </form>
                <p><a href="/">Skip and continue</a></p>
            </section>
            <section id="step-done" hidden>
                <p><strong>All set.</strong></p>
                <p><a class="button" href="/">Continue</a></p>
            </section>
            <p class="message" role="status"></p>
            HTML);
    }

    /** @param array<string, string> $data */
    private function render(string $page, string $title, string $body, array $data = []): never
    {
        Http::pageHeaders();
        $site = $this->e((string) $this->config->get('site_name'));
        $attributes = '';
        foreach ($data as $key => $value) {
            $attributes .= " data-$key=\"{$this->e($value)}\"";
        }
        echo <<<HTML
            <!DOCTYPE html>
            <html lang="en">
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

    private function e(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
