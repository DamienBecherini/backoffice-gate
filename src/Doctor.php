<?php

declare(strict_types=1);

namespace BackofficeGate;

/**
 * `bin/gate doctor`: checks an installed site on its host, from the host itself, with real HTTP requests to the origin.
 * Puts temporary probe files in the web root (a static file, a PHP file, a file under /.well-known/), opens a temporary
 * session and a temporary token, and removes them all at the end, whatever happens.
 */
final class Doctor
{
    private const NAME = 'gate-doctor';

    /** @param ?string $via base URL to send the requests to instead of the origin (a bench, a host behind a proxy) */
    public function __construct(private readonly Config $config, private readonly ?string $via = null)
    {
    }

    /** @return list<array{0: string, 1: bool, 2: string}> label, ok, detail */
    public function run(): array
    {
        $results = [];
        $results[] = ['PHP 8.2 or later', PHP_VERSION_ID >= 80200, PHP_VERSION];
        foreach (['openssl', 'mbstring', 'json'] as $extension) {
            $results[] = ["PHP extension $extension", extension_loaded($extension), ''];
        }
        $results[] = ['origin over HTTPS (passkeys need it, localhost aside)', $this->config->https() || $this->config->rpId() === 'localhost',
            $this->config->origin()];

        $integrity = new Integrity($this->config);
        $docroot = $integrity->state()['docroot'];
        foreach ($integrity->run(false) as $result) {
            $results[] = $result;
        }

        $id = bin2hex(random_bytes(8));
        $static = "/gate-doctor-$id.txt";
        $php = "/gate-doctor-$id.php";
        $wellKnownDir = "$docroot/.well-known";
        $createdWellKnown = !is_dir($wellKnownDir) && mkdir($wellKnownDir, 0755);
        $wellKnown = "/.well-known/gate-doctor-$id.txt";
        $offDir = "/gate-doctor-$id";
        $sessions = new Sessions($this->config);
        $tokens = new Tokens($this->config);
        $session = null;
        $token = null;
        try {
            file_put_contents($docroot . $static, "gate-doctor\n");
            file_put_contents($docroot . $php, "<?php echo class_exists('BackofficeGate\\\\Gate', false) ? 'gate-loaded' : 'gate-not-loaded';\n");
            file_put_contents($docroot . $wellKnown, "gate-doctor\n");
            mkdir($docroot . $offDir, 0755);
            file_put_contents("$docroot$offDir/.htaccess", "RewriteEngine Off\n");
            file_put_contents("$docroot$offDir/file.txt", "gate-doctor\n");
            $session = $sessions->create(self::NAME);
            $cookie = ['Cookie: ' . $this->config->cookieName() . "=$session"];
            $tokens->revoke(self::NAME);
            $token = $tokens->add(self::NAME, [$static], ['GET']);
            Installer::refreshHtaccess($this->config);

            $reach = $this->get('/__gate/login.php');
            $results[] = ['the origin answers from the host (sign-in page)', $reach['status'] === 200,
                $reach['status'] === 0 ? $reach['error'] : 'HTTP ' . $reach['status']];
            if ($reach['status'] === 0) {
                return $results;
            }
            foreach (['static file' => $static, 'PHP file' => $php] as $label => $path) {
                $r = $this->get($path);
                $results[] = ["no session: $label → sign-in page", $r['status'] === 302 && str_contains($r['location'], '/__gate/login.php'),
                    'HTTP ' . $r['status']];
            }
            $r = $this->get("$offDir/file.txt");
            $results[] = ['no session: a directory whose .htaccess switches rewriting off → sign-in page (<If> section)',
                $r['status'] === 302 && str_contains($r['location'], '/__gate/login.php'), 'HTTP ' . $r['status']];
            $r = $this->get('/.well-known/gate-doctor-missing?rest_route=/');
            $results[] = ['no session: missing file under /.well-known/ → not the application', in_array($r['status'], [302, 404], true),
                'HTTP ' . $r['status']];
            $r = $this->get($wellKnown);
            $results[] = ['no session: /.well-known/ open (certificate renewal)', $r['status'] === 200, 'HTTP ' . $r['status']];
            $r = $this->get("$offDir/file.txt", $cookie);
            $results[] = ['session: that directory open', $r['status'] === 200, 'HTTP ' . $r['status']];
            $r = $this->get($static, $cookie);
            $results[] = ['session: static file open', $r['status'] === 200, 'HTTP ' . $r['status']];
            $results[] = ['session: not kept by the browser (Cache-Control)', str_contains($r['cache-control'], 'no-cache'),
                $r['cache-control'] !== '' ? $r['cache-control'] : 'no Cache-Control: mod_headers missing?'];
            $r = $this->get($php, $cookie);
            $results[] = ['session: PHP file open', $r['status'] === 200, 'HTTP ' . $r['status']];
            $prepend = trim($r['body']) === 'gate-loaded';
            $results[] = ['lock 2 by prepend on every PHP file (optional)', true,
                $prepend ? 'active' : 'not active: lock 1 covers PHP files' . ($integrity->state()['profile'] === 'wordpress'
                    ? ', the wp-config.php line covers WordPress' : '')];
            $r = $this->get($static, ['X-Gate-Token: ' . $token]);
            $results[] = ['token: in scope open', $r['status'] === 200, 'HTTP ' . $r['status']];
            $r = $this->get($php, ['X-Gate-Token: ' . $token]);
            $results[] = ['token: out of scope refused', $r['status'] === 302, 'HTTP ' . $r['status']];
            $r = $this->get($static, ['X-Gate-Token: bgt_' . str_repeat('A', 43)]);
            $results[] = ['token: unknown refused', $r['status'] === 302, 'HTTP ' . $r['status']];
        } finally {
            @unlink($docroot . $static);
            @unlink($docroot . $php);
            @unlink($docroot . $wellKnown);
            @unlink("$docroot$offDir/.htaccess");
            @unlink("$docroot$offDir/file.txt");
            @rmdir($docroot . $offDir);
            if ($createdWellKnown) {
                @rmdir($wellKnownDir);
            }
            if ($session !== null) {
                $sessions->destroy($session);
            }
            if ($tokens->revoke(self::NAME)) {
                Installer::refreshHtaccess($this->config);
            }
        }
        return $results;
    }

    /**
     * @param list<string> $headers
     * @return array{status: int, location: string, cache-control: string, body: string, error: string}
     */
    private function get(string $path, array $headers = []): array
    {
        $context = stream_context_create(['http' => [
            'method' => 'GET',
            'header' => implode("\r\n", [...$headers, 'User-Agent: backoffice-gate doctor']),
            'follow_location' => 0,
            'ignore_errors' => true,
            'timeout' => 15,
        ]]);
        $http_response_header = [];
        $body = @file_get_contents(rtrim($this->via ?? $this->config->origin(), '/') . $path, false, $context);
        $result = ['status' => 0, 'location' => '', 'cache-control' => '', 'body' => (string) $body,
            'error' => $body === false ? (error_get_last()['message'] ?? 'no answer') : ''];
        $lines = function_exists('http_get_last_response_headers') ? (http_get_last_response_headers() ?? []) : $http_response_header;
        foreach ($lines as $line) {
            if (preg_match('#\AHTTP/\S+\s+(\d{3})#', $line, $m) === 1) {
                $result['status'] = (int) $m[1];
            } elseif (stripos($line, 'Location:') === 0) {
                $result['location'] = trim(substr($line, 9));
            } elseif (stripos($line, 'Cache-Control:') === 0) {
                $result['cache-control'] = trim(substr($line, 14));
            }
        }
        return $result;
    }
}
