<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\Support;

/**
 * Raised by the fake transport when its script runs out.
 *
 * connectStream() is the main loop of a daemon and does not return on its own,
 * so a test needs a way to stop it. This extends \Error rather than \Exception
 * precisely because the client retries \Exception and lets \Error through -
 * which is also what makes it a check that the retry loop really does treat
 * programming errors as unrecoverable.
 */
final class StopStreaming extends \Error
{
    public function __construct()
    {
        parent::__construct('the scripted stream ended');
    }
}
