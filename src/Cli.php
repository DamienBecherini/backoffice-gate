<?php

declare(strict_types=1);

namespace BackofficeGate;

/** bin/gate: installation, people, sessions, tokens. */
final class Cli
{
    private const USAGE = <<<TXT
        Usage: bin/gate <command> [arguments] [--data=<data directory>]   (or GATE_DATA in the environment)

          install --docroot=<dir> --data=<dir> --origin=https://<host> [--profile=generic] [--site-name=…] [--lang=fr] [--prepend]
          user:add <name> [--display="Full name"]   create a person, print their one-time enrollment link
          user:link <name>                          new enrollment link (new device, lost passkey)
          user:list
          user:remove <name>                        remove a person and end their sessions
          user:reset <name>                         lost device: remove all their passkeys and the backup method, end
                                                    their sessions, print a new enrollment link
          fallback:remove <name>                    remove their backup method (password and code); they can set a new
                                                    one from the sign-in page, with their passkey
          passkey:list <name>                       their passkeys, numbered
          passkey:remove <name> <number>            remove one passkey and end their sessions
          session:list
          session:end <name>                        end all sessions of a person
          token:add <name> --paths=/a/*,/b/* --methods=GET,POST [--days=90]
                                                    token for an AI agent or a script (X-Gate-Token header), shown once
          token:list
          token:revoke <name>
          cron                                      every 5 minutes from the host's cron: delete expired sessions, passes,
                                                    loopback checks and tokens, check the .htaccess block (restored
                                                    if needed) and, for WordPress, wp-config.php and the page cache;
                                                    prints only problems
          doctor [--via=<url>]                      check the site on this host with real requests (temporary probes)

        TXT;

    /** @param list<string> $argv */
    public static function run(array $argv, string $codeDir): int
    {
        [$args, $options] = self::parse(array_slice($argv, 1));
        $command = array_shift($args) ?? 'help';
        try {
            if ($command === 'install') {
                $notes = (new Installer($codeDir))->install([
                    'docroot' => self::required($options, 'docroot'),
                    'data' => self::required($options, 'data'),
                    'origin' => self::required($options, 'origin'),
                    'profile' => $options['profile'] ?? 'generic',
                    'site_name' => $options['site-name'] ?? null,
                    'lang' => isset($options['lang']) ? (string) $options['lang'] : null,
                    'prepend' => isset($options['prepend']),
                ]);
                echo "Installed.\n  " . implode("\n  ", $notes) . "\nNext: bin/gate user:add <name> --data={$options['data']}\n";
                return 0;
            }
            if ($command === 'help' || $command === '--help') {
                echo self::USAGE;
                return 0;
            }
            $data = $options['data'] ?? getenv('GATE_DATA') ?: throw new \InvalidArgumentException('--data=<data directory> is missing');
            $config = Config::load($data);
            $users = new Users($config);
            $sessions = new Sessions($config);
            $log = new Log($config);
            $tokens = new Tokens($config);
            switch ($command) {
                case 'user:add':
                    $name = self::argument($args);
                    $token = $users->add($name, (string) ($options['display'] ?? ''));
                    $log->write('user-added', $name);
                    self::printLink($config, $name, $token);
                    return 0;
                case 'user:link':
                    $name = self::argument($args);
                    $token = $users->newEnrollment($name);
                    $log->write('enrollment-link', $name);
                    self::printLink($config, $name, $token);
                    return 0;
                case 'user:list':
                    foreach ($users->all() as $name => $user) {
                        printf("%-20s %-28s passkeys: %d  fallback: %s%s\n", $name, $user['display'], count($user['passkeys'] ?? []),
                            isset($user['totp_secret']) ? 'yes' : 'no', isset($user['enrollment']) ? '  (enrollment pending)' : '');
                    }
                    return 0;
                case 'user:remove':
                    $name = self::argument($args);
                    $found = $users->remove($name);   // first: a sign-in in between must not leave a session
                    $ended = $sessions->destroyUser($name);
                    $log->write('user-removed', $name);
                    echo $found ? "Removed $name ($ended session(s) ended).\n" : "No such person: $name\n";
                    return $found ? 0 : 1;
                case 'user:reset':
                    $name = self::argument($args);
                    if (!$users->resetCredentials($name)) {
                        echo "No such person: $name\n";
                        return 1;
                    }
                    $ended = $sessions->destroyUser($name);
                    $log->write('user-reset', $name);
                    echo "Passkeys and backup method of $name removed, $ended session(s) ended.\n";
                    $token = $users->newEnrollment($name);
                    $log->write('enrollment-link', $name);
                    self::printLink($config, $name, $token);
                    return 0;
                case 'fallback:remove':
                    $name = self::argument($args);
                    $had = $users->removeFallback($name);
                    $ended = $sessions->destroyUser($name);
                    $log->write('fallback-removed', $name);
                    echo $had ? "Backup method of $name removed, $ended session(s) ended.\n" : "$name has no backup method.\n";
                    return $had ? 0 : 1;
                case 'passkey:list':
                    $name = self::argument($args);
                    $user = $users->find($name) ?? throw new \InvalidArgumentException("no such person: $name");
                    foreach ($user['passkeys'] ?? [] as $i => $passkey) {
                        printf("%d  %-30s created %s, last used %s\n", $i + 1, $passkey['label'] !== '' ? $passkey['label'] : '(no name)',
                            date('Y-m-d', (int) $passkey['created']), $passkey['last_used'] ? date('Y-m-d H:i', (int) $passkey['last_used']) : 'never');
                    }
                    return 0;
                case 'passkey:remove':
                    $name = self::argument($args);
                    $number = $args[1] ?? '';
                    if (preg_match('/\A[1-9][0-9]*\z/', $number) !== 1) {
                        throw new \InvalidArgumentException('missing <number>: see passkey:list');
                    }
                    $label = $users->removePasskey($name, (int) $number);
                    if ($label === null) {
                        echo "No passkey $number for $name (see passkey:list).\n";
                        return 1;
                    }
                    $ended = $sessions->destroyUser($name);
                    $log->write('passkey-removed', $name);
                    echo "Passkey $number" . ($label !== '' ? " ($label)" : '') . " of $name removed, $ended session(s) ended.\n";
                    return 0;
                case 'session:list':
                    foreach ($sessions->all() as $session) {
                        printf("%-20s since %s, until %s\n", $session['user'], date('Y-m-d H:i', $session['created']), date('Y-m-d H:i', $session['expires']));
                    }
                    return 0;
                case 'session:end':
                    $name = self::argument($args);
                    $log->write('sessions-ended', $name);
                    echo $sessions->destroyUser($name) . " session(s) ended.\n";
                    return 0;
                case 'cron':
                case 'cleanup':
                case 'session:cleanup':
                    $sessions->cleanup();
                    (new Passes($config, $sessions))->cleanup();   // after the sessions: a pass whose session ended goes too
                    (new Loopbacks($config))->cleanup();
                    $tokens->all();   // deletes expired token files; the block check below then drops their rules
                    $problems = 0;
                    foreach ((new Integrity($config))->run(true) as [$label, $ok, $detail]) {
                        if (!$ok || $detail !== '') {
                            echo ($ok ? 'fixed  ' : 'FAIL   ') . $label . ($detail !== '' ? " ($detail)" : '') . "\n";
                        }
                        $problems += $ok ? 0 : 1;
                    }
                    return $problems === 0 ? 0 : 1;
                case 'doctor':
                    $failed = 0;
                    foreach ((new Doctor($config, isset($options['via']) ? (string) $options['via'] : null))->run() as [$label, $ok, $detail]) {
                        printf("%-6s %s%s\n", $ok ? 'ok' : 'FAIL', $label, $detail !== '' ? "  ($detail)" : '');
                        $failed += $ok ? 0 : 1;
                    }
                    echo $failed === 0 ? "All checks passed.\n" : "$failed check(s) failed.\n";
                    return $failed === 0 ? 0 : 1;
                case 'token:add':
                    $name = self::argument($args);
                    $list = fn (string $key) => array_values(array_filter(array_map('trim', explode(',', (string) ($options[$key] ?? '')))));
                    $days = isset($options['days']) ? (int) $options['days'] : null;
                    $token = $tokens->add($name, $list('paths'), $list('methods'), $days);
                    try {
                        Installer::refreshHtaccess($config);
                    } catch (\RuntimeException $e) {
                        $tokens->revoke($name);
                        throw $e;
                    }
                    $log->write('token-added', $name);
                    $added = $tokens->find($name);
                    echo "Token for $name (shown once, store it now; send it in the " . Tokens::HEADER . " header):\n$token\n"
                        . 'Allowed: ' . implode(',', $added['methods']) . ' on ' . implode(' ', $added['paths'])
                        . ($days !== null ? ', until ' . date('Y-m-d H:i', (int) $added['expires']) : ', no expiry') . "\n";
                    return 0;
                case 'token:list':
                    foreach ($tokens->all() as $token) {
                        printf("%-20s %-16s %-30s since %s, %s\n", $token['name'], implode(',', $token['methods']), implode(' ', $token['paths']),
                            date('Y-m-d', $token['created']), $token['expires'] !== null ? 'until ' . date('Y-m-d H:i', $token['expires']) : 'no expiry');
                    }
                    return 0;
                case 'token:revoke':
                    $name = self::argument($args);
                    $found = $tokens->revoke($name);
                    Installer::refreshHtaccess($config);
                    $log->write('token-revoked', $name);
                    echo $found ? "Token $name revoked.\n" : "No such token: $name\n";
                    return $found ? 0 : 1;
                default:
                    fwrite(STDERR, self::USAGE);
                    return 2;
            }
        } catch (\InvalidArgumentException $e) {
            fwrite(STDERR, $e->getMessage() . "\n");
            return 2;
        } catch (\RuntimeException $e) {
            fwrite(STDERR, $e->getMessage() . "\n");
            return 1;
        }
    }

    private static function printLink(Config $config, string $name, string $token): void
    {
        $hours = intdiv((int) $config->get('enrollment_lifetime'), 3600);
        echo "Enrollment link for $name (single use, valid $hours h; send it privately):\n"
            . $config->origin() . "/__gate/enroll.php#token=$token\n";
    }

    /** @param list<string> $args */
    private static function argument(array $args): string
    {
        return $args[0] ?? throw new \InvalidArgumentException('missing <name>');
    }

    /** @param array<string, string|true> $options */
    private static function required(array $options, string $key): string
    {
        $value = $options[$key] ?? null;
        return is_string($value) && $value !== '' ? $value : throw new \InvalidArgumentException("--$key is missing");
    }

    /**
     * @param list<string> $argv
     * @return array{0: list<string>, 1: array<string, string|true>}
     */
    private static function parse(array $argv): array
    {
        $args = [];
        $options = [];
        foreach ($argv as $item) {
            if (str_starts_with($item, '--')) {
                [$key, $value] = array_pad(explode('=', substr($item, 2), 2), 2, true);
                $options[$key] = $value;
            } else {
                $args[] = $item;
            }
        }
        return [$args, $options];
    }
}
