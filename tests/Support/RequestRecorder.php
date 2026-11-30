<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\Support;

use Psr\Http\Message\RequestInterface;

/**
 * Records the requests a mocked client actually sent.
 *
 * Guzzle ships a history middleware that writes into an array by reference;
 * a small typed collector reads better in the assertions and keeps the tests
 * free of untyped nested arrays.
 */
final class RequestRecorder implements \Countable
{
    /** @var list<RequestInterface> */
    private array $requests = [];

    public function record(RequestInterface $request): void
    {
        $this->requests[] = $request;
    }

    /** The request recorded at $index, or null when there is none. */
    public function request(int $index): ?RequestInterface
    {
        return $this->requests[$index] ?? null;
    }

    public function count(): int
    {
        return count($this->requests);
    }
}
