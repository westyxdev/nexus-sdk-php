<?php

declare(strict_types=1);

namespace WestyxNexus\Support;

use Composer\InstalledVersions;

/**
 * Resolves the SDK version sent in the X-Nexus-SDK telemetry header.
 */
final class SdkVersion
{
    public const PACKAGE_NAME = 'westyx/nexus';

    /** Fallback version used when Composer metadata is unavailable or non-semver (e.g. dev branch). */
    public const FALLBACK_VERSION = '0.21.1';

    private static ?string $cached = null;

    public static function version(): string
    {
        if (self::$cached !== null) {
            return self::$cached;
        }

        $resolved = null;
        if (class_exists(InstalledVersions::class) && InstalledVersions::isInstalled(self::PACKAGE_NAME)) {
            $pretty = InstalledVersions::getPrettyVersion(self::PACKAGE_NAME);
            if (is_string($pretty)) {
                $normalized = ltrim($pretty, 'vV');
                if (preg_match('/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/', $normalized) === 1) {
                    $resolved = $normalized;
                }
            }
        }

        return self::$cached = $resolved ?? self::FALLBACK_VERSION;
    }

    public static function headerValue(): string
    {
        return 'php/' . self::version();
    }
}
