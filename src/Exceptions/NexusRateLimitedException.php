<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

class NexusRateLimitedException extends NexusException
{
    public function __construct(public readonly ?int $retryAfterSeconds = null)
    {
        parent::__construct('Nexus: rate limited' . ($retryAfterSeconds ? " - retry after {$retryAfterSeconds}s" : ''));
    }
}
