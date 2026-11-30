<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

class NexusBillingException extends NexusException
{
    public function __construct()
    {
        parent::__construct('Nexus: billing overdue - service suspended');
    }
}
