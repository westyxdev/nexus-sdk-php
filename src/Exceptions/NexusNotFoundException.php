<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

class NexusNotFoundException extends NexusException
{
    public function __construct()
    {
        parent::__construct('Nexus: resource not found');
    }
}
