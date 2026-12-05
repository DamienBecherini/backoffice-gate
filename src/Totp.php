<?php

declare(strict_types=1);

namespace BackofficeGate;

use RobThree\Auth\Providers\Qr\BaconQrCodeProvider;
use RobThree\Auth\TwoFactorAuth;

/** TOTP through robthree/twofactorauth; QR codes drawn locally as SVG (no third-party QR service). */
final class Totp
{
    private readonly TwoFactorAuth $tfa;

    public function __construct(Config $config)
    {
        $this->tfa = new TwoFactorAuth(new BaconQrCodeProvider(2, '#ffffff', '#000000', 'svg'), (string) $config->get('site_name'));
    }

    public function newSecret(): string
    {
        return $this->tfa->createSecret();
    }

    public function qrCode(string $label, string $secret): string
    {
        return $this->tfa->getQRCodeImageAsDataUri($label, $secret, 220);
    }

    /** Time slice of the code if it is valid now (one slice of tolerance either side), null otherwise. */
    public function verify(string $secret, mixed $code): ?int
    {
        if (!is_string($code) || preg_match('/\A\d{6}\z/', $code) !== 1) {
            return null;
        }
        $slice = 0;
        return $this->tfa->verifyCode($secret, $code, 1, null, $slice) ? $slice : null;
    }
}
