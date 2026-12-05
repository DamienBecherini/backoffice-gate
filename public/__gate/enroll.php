<?php

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

(new BackofficeGate\Pages(BackofficeGate\Config::load(GATE_DATA)))->enroll();
