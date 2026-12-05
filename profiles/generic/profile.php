<?php

/**
 * Generic profile: the whole site behind the gate (a back office on its own domain, a staging site, a tools directory).
 * Only certificate renewal stays open.
 */
return [
    'protect' => ['/*'],
    'public' => ['/.well-known/*'],
];
