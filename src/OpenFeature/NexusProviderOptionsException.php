<?php

declare(strict_types=1);

namespace WestyxNexus\OpenFeature;

/**
 * A provider option was given a value it cannot work with.
 *
 * Thrown at construction rather than tolerated at evaluation time: a
 * targetingTtl of 0 accepted quietly would turn every single evaluation into a
 * network call, which is the opposite of what the option is for, and it would
 * surface as a latency problem in production rather than as a mistake here.
 */
class NexusProviderOptionsException extends \InvalidArgumentException
{
}
