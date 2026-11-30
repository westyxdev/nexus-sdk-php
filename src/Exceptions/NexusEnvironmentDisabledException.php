<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

/**
 * HTTP 403 `environment_disabled`: the environment is switched off in the Nexus
 * console. The credential is still valid; nothing succeeds until it is switched on.
 */
class NexusEnvironmentDisabledException extends NexusApiException
{
    public const CODE = 'environment_disabled';

    public function __construct(string $operation)
    {
        parent::__construct(
            $operation,
            403,
            self::CODE,
            "nexus: {$operation} refused - the environment is switched off in the Nexus console (HTTP 403 environment_disabled)",
        );
    }
}
