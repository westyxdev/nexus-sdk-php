<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

/**
 * HTTP 423 `service_locked`: the service is locked down in the Nexus console.
 * Background refreshes and the SSE stream stop immediately until unlocked.
 */
class NexusServiceLockedException extends NexusApiException
{
    public const CODE = 'service_locked';

    public function __construct(string $operation)
    {
        parent::__construct(
            $operation,
            423,
            self::CODE,
            "nexus: {$operation} refused - the service is locked in the Nexus console (HTTP 423 service_locked)",
        );
    }
}
