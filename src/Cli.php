<?php

declare(strict_types=1);

namespace BackofficeGate;

/** bin/gate: installation, people, sessions. */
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
          session:cleanup                           delete expired sessions (cron, every few minutes)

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
                case 'session:cleanup':
                    $sessions->cleanup();
                    return 0;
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
