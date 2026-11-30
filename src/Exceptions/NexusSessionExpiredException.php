<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

/**
 * The WIF session expired and could not be refreshed. The SDK fails closed:
 * while WIF is active there is no API-key fallback.
 *
 * The message and the cause are optional so a refresh failure can travel with
 * the reason it failed - an expired developer credential names the command that
 * renews it, and that sentence is the whole value of the error.
 */
class NexusSessionExpiredException extends NexusException
{
    public function __construct(
        string $message = 'Nexus: WIF session expired and could not be refreshed - failing closed (no API-key fallback while WIF is active)',
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }
}
