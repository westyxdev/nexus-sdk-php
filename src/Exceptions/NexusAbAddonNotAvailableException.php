<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

/**
 * The project does not have the AB Testing add-on active (403 from
 * POST /v1/flags/evaluate-ab).
 *
 * This is a distinct type rather than a message on the generic exception because
 * callers act on it differently: it is a permanent condition for the project
 * until someone buys the add-on, not a transient failure to retry. The
 * OpenFeature provider uses it to stop calling the endpoint and to serve the
 * snapshot as a normal static resolution - which is the correct answer for a
 * project that has no per-user targeting to apply.
 */
class NexusAbAddonNotAvailableException extends NexusException
{
    public const CODE = 'ab_testing_addon_not_active';

    public function __construct()
    {
        parent::__construct('Nexus: AB Testing add-on not available for this project');
    }
}
