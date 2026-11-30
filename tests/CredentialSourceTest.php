<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use WestyxNexus\CallableWifCredentialSource;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Exceptions\NexusSessionExpiredException;
use WestyxNexus\Exceptions\NexusTokenSourceException;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\CapturingLogger;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\RequestRecorder;
use WestyxNexus\WifConfig;
use WestyxNexus\WifCredential;
use WestyxNexus\WifCredentialSource;
use WestyxNexus\WifProvider;

/**
 * WifConfig::$credentialSource is the one place the SDK calls back into
 * application code, so it is the one place a fault in application code can
 * enter the SDK.
 *
 * A fault there has to be contained and reported as what it is. Reporting it as
 * an expired session sends an operator to look at trust policies and clock skew
 * for a bug that is in their own class - and the SDK is the only party that
 * knows which of the two happened.
 */
class CredentialSourceTest extends ClientTestCase
{
    private function wifConfig(
        WifCredentialSource $source,
        string $apiKey = '',
        ?CapturingLogger $logger = null,
    ): NexusConfig {
        return new NexusConfig(
            baseUrl: 'https://test.westyx.dev',
            apiKey: $apiKey,
            ttl: 60,
            logger: $logger,
            wif: new WifConfig(provider: WifProvider::KUBERNETES, credentialSource: $source),
        );
    }

    private function exchangeBody(): string
    {
        return json_encode(['session_token' => 'jwt-1', 'expires_in' => 3600], JSON_THROW_ON_ERROR);
    }

    public function testAWorkingOidcSourceIsUsedVerbatim(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->exchangeBody()),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history);

        NexusClient::create(
            $this->wifConfig(CallableWifCredentialSource::oidc(static fn (): string => 'my-oidc-token')),
            $http,
        );

        $body = $this->decodeBody($this->requestAt($history, 0));
        $this->assertSame('my-oidc-token', $body['oidc_token']);
    }

    public function testASourceCanExpressACredentialThatIsNotAnOidcToken(): void
    {
        // The whole point of the interface: the previous closure returned a
        // string, which cannot carry a signed request.
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->exchangeBody()),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history);

        $source = CallableWifCredentialSource::fromCallable(
            static fn (): WifCredential => WifCredential::exchangePayload([
                'provider' => 'aws_iam',
                'aws_sts_request' => ['headers' => ['Host' => 'sts.eu-central-1.amazonaws.com'], 'body' => 'x'],
            ]),
        );

        NexusClient::create($this->wifConfig($source), $http);

        $body = $this->decodeBody($this->requestAt($history, 0));
        $this->assertSame('aws_iam', $body['provider']);
        $sts = $body['aws_sts_request'];
        self::assertIsArray($sts);
        $headers = $sts['headers'];
        self::assertIsArray($headers);
        $this->assertSame('sts.eu-central-1.amazonaws.com', $headers['Host']);
    }

    public function testASourceCanReturnAnAlreadyIssuedSessionAndNoExchangeHappens(): void
    {
        $history = new RequestRecorder();
        // One response only: a second would mean an exchange was attempted.
        $http = $this->mockHttpWithHistory([$this->jsonResponse(200, $this->syncBody())], $history);

        $source = CallableWifCredentialSource::fromCallable(
            static fn (): WifCredential => WifCredential::sessionToken('already-issued-jwt', time() + 3600),
        );

        NexusClient::create($this->wifConfig($source), $http);

        $first = $this->requestAt($history, 0);
        $this->assertSame('/v1/sync', $first->getUri()->getPath());
        $this->assertSame('Bearer already-issued-jwt', $first->getHeaderLine('Authorization'));
    }

    public function testAThrowingSourceIsReportedAsItsOwnFailure(): void
    {
        $this->expectException(NexusTokenSourceException::class);
        $this->expectExceptionMessage('no credentials on this host');

        NexusClient::create(
            $this->wifConfig(CallableWifCredentialSource::fromCallable(
                static function (): WifCredential {
                    throw new \RuntimeException('no credentials on this host');
                },
            )),
            $this->mockHttp([]),
        );
    }

    public function testTheOriginalThrowableIsPreservedAsTheCause(): void
    {
        $original = new \LogicException('the source is wrong');

        try {
            NexusClient::create(
                $this->wifConfig(CallableWifCredentialSource::fromCallable(
                    static function () use ($original): WifCredential {
                        throw $original;
                    },
                )),
                $this->mockHttp([]),
            );
            $this->fail('expected the credential source failure to surface');
        } catch (NexusTokenSourceException $e) {
            $this->assertSame($original, $e->getPrevious());
        }
    }

    public function testASourceFailureIsDistinctFromAnExpiredSession(): void
    {
        try {
            NexusClient::create(
                $this->wifConfig(CallableWifCredentialSource::fromCallable(
                    static function (): WifCredential {
                        throw new \RuntimeException('broken');
                    },
                )),
                $this->mockHttp([]),
            );
            $this->fail('expected the credential source failure to surface');
        } catch (NexusException $e) {
            $this->assertNotInstanceOf(NexusSessionExpiredException::class, $e);
        }
    }

    public function testAnEmptyTokenIsRejectedWithAnActionableMessage(): void
    {
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('it must return a non-empty OIDC token string');

        NexusClient::create(
            $this->wifConfig(CallableWifCredentialSource::oidc(static fn (): string => '')),
            $this->mockHttp([]),
        );
    }

    public function testTheFailureIsReportedThroughTheLogger(): void
    {
        $logger = new CapturingLogger();

        try {
            NexusClient::create(
                $this->wifConfig(
                    CallableWifCredentialSource::fromCallable(static function (): WifCredential {
                        throw new \RuntimeException('broken');
                    }),
                    logger: $logger,
                ),
                $this->mockHttp([]),
            );
        } catch (NexusException) {
            // expected
        }

        $this->assertContains(
            'nexus: the configured WIF credential source raised',
            $logger->messagesAt('error'),
        );
    }

    /**
     * A configured source is the sole resolver, so the aws_iam builder is not
     * prepared behind it - which is what lets a consumer override resolution
     * without aws/aws-sdk-php being installed and without a region resolving.
     */
    public function testASourceOverridesTheAwsIamProviderEntirely(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->exchangeBody()),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history);

        NexusClient::create(
            new NexusConfig(
                baseUrl: 'https://test.westyx.dev',
                wif: new WifConfig(
                    provider: WifProvider::AWS_IAM,
                    credentialSource: CallableWifCredentialSource::oidc(static fn (): string => 'overridden'),
                ),
            ),
            $http,
        );

        $body = $this->decodeBody($this->requestAt($history, 0));
        $this->assertSame('overridden', $body['oidc_token']);
    }

    /**
     * The guard is only a guarantee if nothing bypasses it: `credential()`
     * must be reached from exactly one place.
     */
    public function testNothingOutsideTheGuardInvokesTheSource(): void
    {
        $offenders = [];

        foreach ($this->sourceFiles() as $file) {
            foreach (explode("\n", (string) file_get_contents($file)) as $number => $line) {
                if (!str_contains($line, '->credential()')) {
                    continue;
                }
                $trimmed = trim($line);
                if (str_starts_with($trimmed, '*') || str_starts_with($trimmed, '//')) {
                    continue;
                }
                if ($trimmed === 'return $source->credential();') {
                    continue; // the guard itself
                }
                $offenders[] = basename($file) . ':' . ($number + 1) . ' ' . $trimmed;
            }
        }

        $this->assertSame(
            [],
            $offenders,
            "a credential source must only be reached through NexusClient::invokeCredentialSource()\n"
            . implode("\n", $offenders),
        );
    }

    /** @return list<string> */
    private function sourceFiles(): array
    {
        $files = [];
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator(\dirname(__DIR__) . '/src'),
        );
        foreach ($iterator as $entry) {
            if ($entry instanceof \SplFileInfo && $entry->isFile() && $entry->getExtension() === 'php') {
                $files[] = $entry->getPathname();
            }
        }

        return $files;
    }
}
