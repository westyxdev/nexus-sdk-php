<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

class NexusPublicKeyException extends NexusException
{
    public function __construct()
    {
        parent::__construct('Nexus: operation not permitted for public (PK) keys');
    }
}
