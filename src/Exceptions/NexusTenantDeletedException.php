<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

/**
 * HTTP 410 `tenant_deleted`: the tenant has been soft-deleted in Nexus.
 * Terminal and fail-closed: cached snapshots must not be served and streams/polling stop immediately.
 */
class NexusTenantDeletedException extends NexusApiException
{
    public const CODE = 'tenant_deleted';

    public function __construct(string $operation)
    {
        parent::__construct(
            $operation,
            410,
            self::CODE,
            "nexus: {$operation} refused - the tenant has been deleted (HTTP 410 tenant_deleted)",
        );
    }
}
