<?php

declare(strict_types=1);

namespace BackofficeGate;

/** bin/gate: installation, people, sessions, tokens. */
final class Cli
{
    private const USAGE = <<<TXT
        Usage: bin/gate <command> [arguments] [--data=<data directory>]   (or GATE_DATA in the environment)

          install --docroot=<dir> --data=<dir> --origin=https://<host> [--profile=generic] [--site-name=…] [--prepend]
          user:add <name> [--display="Full name"]   create a person, print their one-time enrollment link
          user:link <name>                          new enrollment link (new device, lost passkey)
          user:list
          user:remove <name>                        remove a person and end their sessions
          session:list
          session:end <name>                        end all sessions of a person
          token:add <name> --paths=/a/*,/b/* --methods=GET,POST [--days=90]
                                                    token for an AI agent or a script (X-Gate-Token header), shown once
          token:list
          token:revoke <name>
          cleanup                                   delete expired sessions and tokens (cron, every few minutes)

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
                    $ended = $sessions->destroyUser($name);
                    $found = $users->remove($name);
                    $log->write('user-removed', $name);
                    echo $found ? "Removed $name ($ended session(s) ended).\n" : "No such person: $name\n";
                    return $found ? 0 : 1;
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
                case 'cleanup':
                case 'session:cleanup':
                    $sessions->cleanup();
                    $before = count(glob($config->tokensDir() . '/*') ?: []);
                    if (count($tokens->all()) !== $before) {
                        Installer::refreshHtaccess($config);
                    }
                    return 0;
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
