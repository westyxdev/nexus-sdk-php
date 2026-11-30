<?php

declare(strict_types=1);

namespace WestyxNexus\Support;

use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;

/**
 * Diagnostic logging that cannot become a failure of the operation it reports on.
 *
 * A PSR-3 logger may throw - a Monolog handler whose disk is full is the common
 * case - and the SDK logs from inside the config, secret and WIF paths, which
 * must not fail because a diagnostic write did. A throwing sink is contained
 * here: it is the only sink, so its own failure cannot be reported through it.
 */
final class SafeLog
{
    /** @param array<string, mixed> $context */
    public static function debug(?LoggerInterface $logger, string $message, array $context = []): void
    {
        self::write($logger, LogLevel::DEBUG, $message, $context);
    }

    /** @param array<string, mixed> $context */
    public static function info(?LoggerInterface $logger, string $message, array $context = []): void
    {
        self::write($logger, LogLevel::INFO, $message, $context);
    }

    /** @param array<string, mixed> $context */
    public static function warning(?LoggerInterface $logger, string $message, array $context = []): void
    {
        self::write($logger, LogLevel::WARNING, $message, $context);
    }

    /** @param array<string, mixed> $context */
    public static function error(?LoggerInterface $logger, string $message, array $context = []): void
    {
        self::write($logger, LogLevel::ERROR, $message, $context);
    }

    /** @param array<string, mixed> $context */
    private static function write(?LoggerInterface $logger, string $level, string $message, array $context): void
    {
        if ($logger === null) {
            return;
        }

        try {
            $logger->log($level, $message, $context);
        } catch (\Throwable) {
            // The sink is broken; there is nowhere left to report that.
        }
    }
}
