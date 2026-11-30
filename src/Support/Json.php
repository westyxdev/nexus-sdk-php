<?php

declare(strict_types=1);

namespace WestyxNexus\Support;

use WestyxNexus\Exceptions\NexusException;

/**
 * JSON encode/decode that always reports failure.
 *
 * json_encode() returns false on unencodable input (most commonly a string that
 * is not valid UTF-8), and json_decode() returns null both for the JSON literal
 * `null` and for a parse error. Both silent modes are treated as errors here:
 * an unencodable request body must not be sent as an empty payload, and a
 * config value that decodes to null must be distinguishable from one that
 * failed to parse.
 */
final class Json
{
    /**
     * @param mixed $value
     *
     * @throws NexusException when the value cannot be encoded
     */
    public static function encode(#[\SensitiveParameter] mixed $value, string $operation): string
    {
        try {
            return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (\JsonException $e) {
            // The message names the failure mode only - never the value, which
            // for setSecret() is the secret itself.
            throw new NexusException(
                "nexus: {$operation} request body could not be encoded as JSON: " . $e->getMessage(),
                0,
                $e,
            );
        }
    }

    /**
     * Decode a JSON document that must be an array/object.
     *
     * @return array<mixed>
     *
     * @throws NexusException when the payload is not valid JSON or not an array
     */
    public static function decodeArray(string $raw, string $operation): array
    {
        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException $e) {
            throw new NexusException("nexus: invalid {$operation} response body", 0, $e);
        }

        if (!is_array($decoded)) {
            throw new NexusException("nexus: invalid {$operation} response body");
        }

        return $decoded;
    }

    /**
     * Decode a value that may legitimately be any JSON type, distinguishing a
     * successful decode of `null` from a parse failure.
     *
     * @return array{0: bool, 1: mixed} [$ok, $value]
     */
    public static function tryDecode(string $raw): array
    {
        try {
            return [true, json_decode($raw, true, 512, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING)];
        } catch (\JsonException) {
            return [false, null];
        }
    }
}
