<?php
/**
 * Installs the proof of concept on a document root (run with the PHP CLI, as the user PHP-FPM runs as):
 *
 *   php install.php <document root> <data directory> [--owner=<user>]
 *
 * - data directory (outside the document root): config.php (cookie name, duration, key), sessions/ (mode 0711:
 *   Apache can test that a file exists, nobody can list it), prepend.php (stub that defines GATE_DATA, then requires
 *   gate/prepend.php from this directory);
 * - document root: .user.ini (auto_prepend_file) and .htaccess (session check by Apache), overwritten.
 *
 * --owner: chown the data directory to this user (Docker bench: install runs as root, PHP-FPM as www-data).
 * Prints the sign-in key once.
 */
declare(strict_types=1);

$args = array_values(array_filter(array_slice($argv, 1), fn ($a) => !str_starts_with($a, '--')));
$owner = null;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--owner=')) {
        $owner = substr($arg, 8);
    }
}
if (count($args) !== 2) {
    fwrite(STDERR, "usage: php install.php <document root> <data directory> [--owner=<user>]\n");
    exit(2);
}
[$docroot, $data] = $args;
$docroot = realpath($docroot) ?: exit("document root not found: $docroot\n");
if (!is_dir($data) && !mkdir($data, 0711, true)) {
    exit("cannot create $data\n");
}
$data = realpath($data);
if (str_starts_with($data . '/', $docroot . '/')) {
    exit("the data directory must be outside the document root\n");
}

$sessions = "$data/sessions";
if (!is_dir($sessions)) {
    mkdir($sessions, 0711);
}
chmod($data, 0711);
chmod($sessions, 0711);

$key = bin2hex(random_bytes(16));
$config = [
    'cookie' => 'gate_poc',   // the real gate: __Host-… (HTTPS only)
    'duration' => 12 * 3600,
    'key' => $key,
];
file_put_contents("$data/config.php", "<?php\nreturn " . var_export($config, true) . ";\n");
chmod("$data/config.php", 0600);

$prepend = __DIR__ . '/gate/prepend.php';
file_put_contents("$data/prepend.php", "<?php\nconst GATE_DATA = " . var_export($data, true) . ";\nrequire "
    . var_export($prepend, true) . ";\n");
chmod("$data/prepend.php", 0644);

if ($owner !== null) {
    foreach (["$data", $sessions, "$data/config.php", "$data/prepend.php"] as $path) {
        chown($path, $owner);
    }
}

file_put_contents("$docroot/.user.ini", "; backoffice-gate (proof of concept)\nauto_prepend_file = \"$data/prepend.php\"\n");

// Valid session: sets GATE_OK and lets the following rules (the application's own) run; no [L] for it.
// /prepend-test/ is left open here on purpose: the prepend script must refuse it on its own.
$cookie = preg_quote($config['cookie'], '/');
$htaccess = <<<HTACCESS
# BEGIN backoffice-gate (proof of concept, written by install.php)
<Files ".user.ini">
    Require all denied
</Files>
RewriteEngine On
RewriteCond %{HTTP_COOKIE} (?:^|;\s*){$cookie}=([a-f0-9]{64})(?:;|$)
RewriteCond $sessions/%1 -f
RewriteRule ^ - [E=GATE_OK:1]
RewriteCond %{ENV:GATE_OK} !=1
RewriteCond %{REQUEST_URI} !^/(?:\.well-known|__gate|prepend-test)/
RewriteRule ^ /__gate/login.php [R=302,L]
# END backoffice-gate

HTACCESS;
file_put_contents("$docroot/.htaccess", $htaccess);

echo "installed\n  document root: $docroot\n  data: $data\n  sign-in key: $key\n";
