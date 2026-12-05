<?php

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

(new BackofficeGate\Api(BackofficeGate\Config::load(GATE_DATA)))->handle((string) ($_GET['action'] ?? ''));
