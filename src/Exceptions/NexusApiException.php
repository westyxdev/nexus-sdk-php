<?php

declare(strict_types=1);

namespace WestyxNexus\Exceptions;

/**
 * The API answered with a status no narrower exception describes.
 *
 * `getCode()` is the HTTP status, as with Guzzle's RequestException; `$errorCode`
 * is the server's `error` code, or null. The message never carries the body.
 */
class NexusApiException extends NexusException
{
    public function __construct(
        public readonly string $operation,
        public readonly int $status,
        public readonly ?string $errorCode = null,
        ?string $message = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct(
            $message ?? "nexus: {$operation} failed with HTTP {$status}" . ($errorCode !== null ? " ({$errorCode})" : ''),
            $status,
            $previous,
        );
    }
}
