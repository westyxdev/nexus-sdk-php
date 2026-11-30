<?php

declare(strict_types=1);

namespace WestyxNexus\Http;

use Psr\Http\Message\ResponseInterface;
use WestyxNexus\Exceptions\NexusAbAddonNotAvailableException;
use WestyxNexus\Exceptions\NexusApiException;
use WestyxNexus\Exceptions\NexusBillingException;
use WestyxNexus\Exceptions\NexusEnvironmentDisabledException;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Exceptions\NexusNotFoundException;
use WestyxNexus\Exceptions\NexusQuarantinedException;
use WestyxNexus\Exceptions\NexusRateLimitedException;
use WestyxNexus\Exceptions\NexusServiceLockedException;
use WestyxNexus\Exceptions\NexusTenantDeletedException;
use WestyxNexus\Exceptions\NexusUnauthorizedException;

/**
 * The single status-code to exception mapping for every Nexus endpoint.
 */
final class ResponseMapper
{
    /** Bound on an error payload read for its error code and quarantine details. */
    private const ERROR_BODY_LIMIT = 4096;

    /** Safe upper bound on Retry-After header delays (1 hour). */
    public const MAX_RETRY_AFTER_SECONDS = 3600;

    /** Legacy backend wire string for ErrAddonNotAvailable before machine code mapping. */
    private const LEGACY_AB_ADDON_ERROR = 'ab_testing add-on not active';

    /**
     * Map a response to the exception it represents, or null when the status is
     * one the caller treats as success.
     *
     * @param int[]              $successStatuses statuses the caller handles itself
     * @param array<int, string> $messages        endpoint-specific message overrides
     */
    public static function toException(
        ResponseInterface $response,
        string $operation,
        array $successStatuses = [200],
        array $messages = [],
    ): ?NexusException {
        $status = $response->getStatusCode();
        if (in_array($status, $successStatuses, true)) {
            return null;
        }

        if (isset($messages[$status])) {
            return new NexusException($messages[$status]);
        }

        return self::forStatus(
            $status,
            BodyReader::readPrefix($response->getBody(), self::ERROR_BODY_LIMIT),
            $operation,
            self::retryAfter($response),
        );
    }

    /**
     * The exception for a refused request, from its status and a bounded prefix
     * of its body. Shared with the stream, whose transport is not PSR-18.
     */
    public static function forStatus(int $status, string $body, string $operation, ?int $retryAfter = null): NexusException
    {
        $decoded = json_decode($body, true);
        $rawError = is_array($decoded) && is_string($decoded['error'] ?? null) ? $decoded['error'] : null;
        $code = self::errorCode($rawError);

        return match (true) {
            $status === 401 => new NexusUnauthorizedException(),
            $status === 402 => new NexusBillingException(),
            $status === 403 && $code === NexusEnvironmentDisabledException::CODE => new NexusEnvironmentDisabledException($operation),
            $status === 403
                && $operation === 'evaluateAb'
                && ($code === NexusAbAddonNotAvailableException::CODE || $rawError === self::LEGACY_AB_ADDON_ERROR) => new NexusAbAddonNotAvailableException(),
            $status === 404 => new NexusNotFoundException(),
            $status === 410 => new NexusTenantDeletedException($operation),
            $status === 423 && $code === NexusServiceLockedException::CODE => new NexusServiceLockedException($operation),
            $status === 429 && $code === 'quarantined' && is_array($decoded) => new NexusQuarantinedException(
                is_string($decoded['reason'] ?? null) ? $decoded['reason'] : 'unknown',
                is_string($decoded['expires_at'] ?? null) ? $decoded['expires_at'] : '',
            ),
            $status === 429 => new NexusRateLimitedException($retryAfter),
            default => new NexusApiException($operation, $status, $code),
        };
    }

    /** The server's `error` code when it is a plain identifier; anything else is not echoed. */
    private static function errorCode(mixed $value): ?string
    {
        return is_string($value) && preg_match('/^[A-Za-z0-9_.-]{1,64}$/', $value) === 1 ? $value : null;
    }

    /**
     * Retry-After in seconds (delta-seconds or RFC 9110 HTTP-date), clamped to
     * [1, MAX_RETRY_AFTER_SECONDS], or null when absent/past/unparseable.
     */
    public static function retryAfter(ResponseInterface $response): ?int
    {
        $header = trim($response->getHeaderLine('Retry-After'));
        if ($header === '') {
            return null;
        }

        $seconds = self::parseRetryAfterSeconds($header);

        return ($seconds !== null && $seconds > 0) ? min($seconds, self::MAX_RETRY_AFTER_SECONDS) : null;
    }

    private static function parseRetryAfterSeconds(string $header): ?int
    {
        if (ctype_digit($header)) {
            return strlen($header) > 10 ? self::MAX_RETRY_AFTER_SECONDS : (int) $header;
        }

        // Explicit RFC 9110 IMF-fixdate format (DateTimeInterface::RFC7231 is deprecated in PHP 8.5).
        $parsed = \DateTimeImmutable::createFromFormat('D, d M Y H:i:s \G\M\T', $header, new \DateTimeZone('UTC'));
        $timestamp = $parsed !== false ? $parsed->getTimestamp() : strtotime($header);

        return $timestamp === false ? null : $timestamp - time();
    }
}
