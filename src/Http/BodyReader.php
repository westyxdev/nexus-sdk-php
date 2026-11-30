<?php

declare(strict_types=1);

namespace WestyxNexus\Http;

use Psr\Http\Message\StreamInterface;
use WestyxNexus\Exceptions\NexusException;

/**
 * Reads a PSR-7 response body up to a hard byte limit.
 */
final class BodyReader
{
    /** Chunk size for incremental reads. */
    private const CHUNK = 8192;

    /** Maximum consecutive empty reads when !eof() before treating stream as ended. */
    private const MAX_EMPTY_READS = 3;

    /**
     * Read at most $limit bytes. Exceeding the limit is an error, not a
     * truncation.
     *
     * @throws NexusException when the body is larger than $limit
     */
    public static function read(StreamInterface $body, int $limit, string $operation): string
    {
        $size = $body->getSize();
        if ($size !== null && $size > $limit) {
            throw new NexusException(
                "nexus: {$operation} response exceeded the {$limit} byte limit",
            );
        }

        $data = '';
        $emptyReads = 0;

        while (!$body->eof()) {
            $remaining = $limit - strlen($data);
            if ($remaining <= 0) {
                // One more byte would exceed the limit: probe for it so an
                // exactly-at-limit body still succeeds.
                if ($body->read(1) !== '') {
                    throw new NexusException(
                        "nexus: {$operation} response exceeded the {$limit} byte limit",
                    );
                }
                break;
            }
            $chunk = $body->read(min(self::CHUNK, $remaining));
            if ($chunk === '') {
                ++$emptyReads;
                if ($emptyReads >= self::MAX_EMPTY_READS) {
                    break;
                }

                continue;
            }
            $emptyReads = 0;
            $data .= $chunk;
        }

        return $data;
    }

    /**
     * Read a bounded prefix of a body for diagnostic purposes (error payloads).
     * Never throws: an unreadable or oversized error body must not mask the
     * status-code error the caller is about to raise.
     */
    public static function readPrefix(StreamInterface $body, int $limit): string
    {
        try {
            $data = '';
            $emptyReads = 0;

            while (!$body->eof() && strlen($data) < $limit) {
                $chunk = $body->read(min(self::CHUNK, $limit - strlen($data)));
                if ($chunk === '') {
                    ++$emptyReads;
                    if ($emptyReads >= self::MAX_EMPTY_READS) {
                        break;
                    }

                    continue;
                }
                $emptyReads = 0;
                $data .= $chunk;
            }

            return $data;
        } catch (\Throwable) {
            return '';
        }
    }
}
