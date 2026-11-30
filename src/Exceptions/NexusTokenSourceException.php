<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

/**
 * The consumer-supplied WifConfig::$credentialSource raised.
 *
 * Distinct from NexusSessionExpiredException on purpose: this is a fault in
 * application code, not the backend refusing a credential, and the two lead an
 * operator to look in completely different places. The original throwable is
 * available through getPrevious().
 */
class NexusTokenSourceException extends NexusException
{
    public function __construct(\Throwable $previous)
    {
        parent::__construct(
            'nexus: the configured WIF credential source raised: ' . $previous->getMessage(),
            0,
            $previous,
        );
    }
}
