<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

/**
 * Thrown when a secret read or write is attempted on a `kind=frontend` service.
 */
class NexusServiceKindMismatchException extends NexusException
{
    public function __construct()
    {
        parent::__construct('nexus: secrets are not available on frontend services');
    }
}
