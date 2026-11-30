<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\Support;

use Psr\Log\AbstractLogger;

/**
 * A PSR-3 logger that throws on every write, standing in for a real one whose
 * sink has failed - a Monolog handler on a full disk, a down syslog target.
 */
final class ThrowingLogger extends AbstractLogger
{
    public function __construct(private readonly string $message = 'logger sink is down')
    {
    }

    public function log($level, \Stringable|string $message, array $context = []): void
    {
        throw new \RuntimeException($this->message);
    }
}
