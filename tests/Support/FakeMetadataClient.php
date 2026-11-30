<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\Support;

use WestyxNexus\Http\MetadataClient;

/**
 * A metadata endpoint that answers from a table instead of the network.
 */
final class FakeMetadataClient extends MetadataClient
{
    /** @var list<array{method: string, url: string}> */
    public array $calls = [];

    /**
     * @param array<string, array{0: int, 1: string, 2?: array<string, string>}> $answers URL substring => [status, body, optional response headers]
     */
    public function __construct(private readonly array $answers = [])
    {
        parent::__construct();
    }

    /**
     * @param array<string, string> $headers
     *
     * @return array{0: int, 1: string}
     */
    public function request(
        string $method,
        string $url,
        #[\SensitiveParameter]
        array $headers,
        int $timeoutSeconds,
    ): array {
        [$status, $body] = $this->requestWithHeaders($method, $url, $headers, $timeoutSeconds);

        return [$status, $body];
    }

    /**
     * @param array<string, string> $headers
     *
     * @return array{0: int, 1: string, 2: array<string, string>}
     */
    public function requestWithHeaders(
        string $method,
        string $url,
        #[\SensitiveParameter]
        array $headers,
        int $timeoutSeconds,
    ): array {
        $this->calls[] = ['method' => $method, 'url' => $url];

        foreach ($this->answers as $needle => $answer) {
            if (str_contains($url, $needle)) {
                $respHeaders = [];
                foreach ($answer[2] ?? [] as $k => $v) {
                    $respHeaders[strtolower($k)] = $v;
                }

                return [$answer[0], $answer[1], $respHeaders];
            }
        }

        return [0, '', []];
    }
}
