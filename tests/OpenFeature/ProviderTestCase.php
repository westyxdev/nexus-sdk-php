<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\OpenFeature;

use OpenFeature\interfaces\provider\ResolutionDetails;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use WestyxNexus\NexusClient;
use WestyxNexus\OpenFeature\NexusProvider;
use WestyxNexus\OpenFeature\NexusProviderOptions;

/**
 * A NexusClient stub for the provider tests.
 *
 * The provider reads exactly four methods, so the stub implements those four and
 * nothing else: the snapshot predicate, the flag enumeration the one-request
 * contract needs, the config reader, and the targeted evaluation.
 */
abstract class ProviderTestCase extends TestCase
{
    /**
     * Every evaluateAb call the provider made.
     *
     * @var list<array{0: array<mixed>, 1: string, 2: array<mixed>}>
     */
    protected array $abCalls = [];

    /**
     * @param array<string, bool>  $flags
     * @param array<string, mixed> $configs
     * @param array<string, bool>  $abResults results the endpoint answers with
     */
    protected function client(
        array $flags = [],
        array $configs = [],
        array $abResults = [],
        ?\Throwable $abError = null,
    ): NexusClient&Stub {
        $client = $this->createStub(NexusClient::class);

        $client->method('findFlag')
            ->willReturnCallback(static fn (string $key): ?bool => $flags[$key] ?? null);

        $client->method('getFlag')
            ->willReturnCallback(static fn (string $key, bool $default = false): bool => $flags[$key] ?? $default);

        $client->method('getAllFlags')->willReturn($flags);

        // The provider passes its own \stdClass sentinel as the default and
        // compares identity, so echoing the default back is what signals absence.
        $client->method('getConfig')
            ->willReturnCallback(static fn (string $key, mixed $default = null): mixed => array_key_exists($key, $configs) ? $configs[$key] : $default);

        $client->method('evaluateAb')
            ->willReturnCallback(function (array $keys, string $userId, array $attributes = []) use ($abResults, $abError): array {
                $this->abCalls[] = [$keys, $userId, $attributes];

                if ($abError !== null) {
                    throw $abError;
                }

                // The endpoint answers every requested key; anything the test did
                // not pin explicitly comes back false, as the service would.
                $answer = [];
                foreach ($keys as $key) {
                    if (!is_string($key)) {
                        continue;
                    }
                    $answer[$key] = $abResults[$key] ?? false;
                }

                return $answer;
            });

        return $client;
    }

    /**
     * Asserts the resolution carries an error with this code.
     *
     * getError() is nullable, so this keeps every call site free of a null guard
     * that would otherwise report "call on null" instead of the missing error.
     */
    protected function assertErrorCode(string $expected, ResolutionDetails $result): void
    {
        $error = $result->getError();
        $this->assertNotNull($error, "expected a resolution error with code {$expected}");
        $this->assertSame($expected, (string) $error->getResolutionErrorCode());
    }

    /**
     * The resolution's error message.
     *
     * This SDK's ResolutionError keeps it on getResolutionErrorMessage() and
     * never passes it to the Exception it extends, so getMessage() is empty.
     */
    protected function errorMessage(ResolutionDetails $result): string
    {
        $error = $result->getError();
        $this->assertNotNull($error, 'expected a resolution error');

        return (string) $error->getResolutionErrorMessage();
    }

    /**
     * @param array<string, bool>  $flags
     * @param array<string, mixed> $configs
     * @param array<string, bool>  $abResults
     */
    protected function provider(
        array $flags = [],
        array $configs = [],
        array $abResults = [],
        ?\Throwable $abError = null,
        ?NexusProviderOptions $options = null,
    ): NexusProvider {
        return new NexusProvider($this->client($flags, $configs, $abResults, $abError), $options);
    }
}
