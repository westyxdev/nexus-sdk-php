<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

class NexusUnauthorizedException extends NexusException
{
    public function __construct(?string $message = null)
    {
        parent::__construct($message ?? 'Nexus: unauthorized - check API key and slug');
    }
}
