<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

/**
 * The developer credentials for this endpoint are missing or expired.
 *
 * A subclass of NexusSessionExpiredException on purpose: the client's
 * fail-closed path tests for that type, so this one passes through it intact
 * and the actionable "run: westyx dev setup" message reaches the caller instead
 * of being replaced by the generic session-expired text.
 */
final class NexusDeveloperCredentialsException extends NexusSessionExpiredException
{
}
