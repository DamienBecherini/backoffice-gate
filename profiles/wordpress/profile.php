<?php

/**
 * WordPress profile: the whole WordPress install behind the gate. Meant for a back office whose public site is served
 * elsewhere (a static export, a headless front end). Only certificate renewal stays open.
 *
 * The installer also (docs/architecture.md, « WordPress profile »):
 * - writes one line at the top of wp-config.php that loads the gate (lock 2, before WordPress loads anything);
 * - sets WP_CACHE to false (no page cache on a back office) and DISABLE_WP_CRON to true (WordPress's own cron calls
 *   wp-cron.php over HTTP without a session, the gate refuses it: run `php wp-cron.php` from the host's cron instead);
 * - installs the must-use plugin (lock 3, and watching locks 1 and 2 and the page cache).
 *
 * REST API for AI agents: a token limited to /wp-json/* (bin/gate token:add), plus a WordPress application password.
 */
return [
    'protect' => ['/*'],
    'public' => ['/.well-known/*'],
];
