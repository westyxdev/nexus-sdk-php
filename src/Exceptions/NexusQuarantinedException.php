<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

class NexusQuarantinedException extends NexusException
{
    public function __construct(
        public readonly string $reason,
        public readonly string $expiresAt,
    ) {
        parent::__construct("Nexus: quarantined until {$expiresAt}: {$reason}");
    }
}
