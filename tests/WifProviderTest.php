<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use WestyxNexus\DevCredentials;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\FakeMetadataClient;
use WestyxNexus\WifProvider;

final class WifProviderTest extends ClientTestCase
{
    private const GCP_PROBE = 'metadata.google.internal/computeMetadata/v1/';
    private const AZURE_PROBE = '169.254.169.254/metadata/instance';
    private const AZURE_TOKEN = '169.254.169.254/metadata/identity/oauth2/token';

    /** @var list<string> */
    private array $tempFiles = [];

    protected function tearDown(): void
    {
        parent::tearDown();
        foreach ($this->tempFiles as $file) {
            @unlink($file);
        }
        $this->tempFiles = [];
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE');
        putenv('AZURE_FEDERATED_TOKEN_FILE');
        putenv('WESTYX_DEV_TOKEN');
    }

    private function tempFile(string $prefix, string $contents = ''): string
    {
        $file = (string) tempnam(sys_get_temp_dir(), $prefix);
        file_put_contents($file, $contents);
        $this->tempFiles[] = $file;

        return $file;
    }

    // ── the vocabulary ────────────────────────────────────────────────────────

    public function testTheBackingValueIsTheWireStringAndNeedsNoMappingTable(): void
    {
        self::assertSame('aws_iam', WifProvider::AWS_IAM->value);
        self::assertSame(
            '{"provider":"aws_iam"}',
            json_encode(['provider' => WifProvider::AWS_IAM], JSON_THROW_ON_ERROR),
        );
    }

    public function testFromWireNormalisesCaseAndWhitespace(): void
    {
        self::assertSame(WifProvider::AWS_IAM, WifProvider::fromWire(' AWS_IAM '));
        self::assertSame(WifProvider::DEVELOPER, WifProvider::fromWire('developer'));
    }

    public function testFromWireNamesTheValueAndTheAcceptedSet(): void
    {
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('unknown WIF provider "okta"');
        WifProvider::fromWire('okta');
    }

    public function testAwsIamNamesWhatToCallInsteadOfReportingAnUnknownProvider(): void
    {
        // The value is wire-legal, so "Unknown WIF provider" was the wrong answer.
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('signs an STS request rather than reading an OIDC token');
        WifProvider::AWS_IAM->fetchToken($this->wifContext());
    }

    public function testAutoCannotProduceACredential(): void
    {
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('must be resolved through WifProvider::detect()');
        WifProvider::AUTO->resolve($this->wifContext());
    }

    // ── token production ──────────────────────────────────────────────────────

    public function testAwsReadsTheWebIdentityFileAndTrims(): void
    {
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE=' . $this->tempFile('wif', "  aws-web-identity-token\n"));
        self::assertSame('aws-web-identity-token', WifProvider::AWS->fetchToken($this->wifContext()));
    }

    public function testAwsWithoutTheEnvVarThrows(): void
    {
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE');
        $this->expectException(NexusException::class);
        WifProvider::AWS->fetchToken($this->wifContext());
    }

    public function testGcpRequestsTheConfiguredAudience(): void
    {
        $metadata = new FakeMetadataClient([
            'service-accounts/default/identity' => [200, "gcp-identity-jwt\n"],
        ]);

        self::assertSame(
            'gcp-identity-jwt',
            WifProvider::GCP->fetchToken($this->wifContext(metadata: $metadata, audience: 'my-audience')),
        );
        self::assertStringContainsString('audience=my-audience', $metadata->calls[0]['url']);
    }

    public function testGcpFallsBackToTheNexusDefaultAudience(): void
    {
        $metadata = new FakeMetadataClient(['service-accounts/default/identity' => [200, 'jwt']]);
        WifProvider::GCP->fetchToken($this->wifContext(metadata: $metadata));
        self::assertStringContainsString('audience=westyx-nexus', $metadata->calls[0]['url']);
    }

    // ── Azure: the projected file, then IMDS ──────────────────────────────────

    public function testAzurePrefersTheProjectedTokenFile(): void
    {
        putenv('AZURE_FEDERATED_TOKEN_FILE=' . $this->tempFile('wif-azure', "azure-federated-jwt\n"));
        $metadata = new FakeMetadataClient([self::AZURE_TOKEN => [200, '{"access_token":"imds-jwt"}']]);

        self::assertSame(
            'azure-federated-jwt',
            WifProvider::AZURE->fetchToken($this->wifContext(metadata: $metadata)),
        );
        self::assertSame([], $metadata->calls, 'the file is free; IMDS must not be called');
    }

    public function testAzureImdsDecodesTheAccessToken(): void
    {
        putenv('AZURE_FEDERATED_TOKEN_FILE');
        $metadata = new FakeMetadataClient([self::AZURE_TOKEN => [200, '{"access_token":"imds-jwt"}']]);

        self::assertSame(
            'imds-jwt',
            WifProvider::AZURE->fetchToken($this->wifContext(metadata: $metadata, audience: 'api://client-id')),
        );
        self::assertStringContainsString('resource=api%3A%2F%2Fclient-id', $metadata->calls[0]['url']);
    }

    /**
     * Azure AD rejects the generic default, so the SDK refuses to send it rather
     * than letting IMDS answer with a confusing 400.
     */
    public function testAzureImdsRefusesTheGenericDefaultAudience(): void
    {
        putenv('AZURE_FEDERATED_TOKEN_FILE');
        $metadata = new FakeMetadataClient([self::AZURE_TOKEN => [200, '{"access_token":"imds-jwt"}']]);

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('api://<client-id>');
        WifProvider::AZURE->fetchToken($this->wifContext(metadata: $metadata));
    }

    public function testAzureImdsRejectsAnEmptyAccessToken(): void
    {
        putenv('AZURE_FEDERATED_TOKEN_FILE');
        $metadata = new FakeMetadataClient([self::AZURE_TOKEN => [200, '{"access_token":""}']]);

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('empty access_token');
        WifProvider::AZURE->fetchToken($this->wifContext(metadata: $metadata, audience: 'api://client-id'));
    }

    // ── detection order ───────────────────────────────────────────────────────

    public function testKubernetesIsNotSelectedWithoutItsProjectedFile(): void
    {
        // The suite does not run inside a pod, so the k8s file is absent; this
        // pins that the absence is what makes the chain move on.
        self::assertFalse(WifProvider::KUBERNETES->isAvailable($this->wifContext()));
    }

    public function testAwsIsSelectedWhenTheEnvVarNamesAnExistingFile(): void
    {
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE=' . $this->tempFile('wif-aws'));
        self::assertSame(WifProvider::AWS, WifProvider::detect($this->wifContext()));
    }

    public function testAStaleEnvVarWithNoFileSelectsNothing(): void
    {
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE=/tmp/nexus-wif-missing-' . uniqid());
        putenv('AZURE_FEDERATED_TOKEN_FILE=/tmp/nexus-wif-missing-' . uniqid());

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('no WIF provider could be detected');
        WifProvider::detect($this->wifContext(devCredentials: new DevCredentials($this->emptyDir())));
    }

    /**
     * The governing principle: every free filesystem check precedes every
     * network probe. An AKS workload must not wait on a GCP probe that cannot
     * succeed to find a credential that was in a local file all along.
     */
    public function testTheAzureFileIsCheckedBeforeTheGcpProbe(): void
    {
        putenv('AZURE_FEDERATED_TOKEN_FILE=' . $this->tempFile('wif-azure'));
        $metadata = new FakeMetadataClient([self::GCP_PROBE => [200, 'ok', ['Metadata-Flavor' => 'Google']]]);

        self::assertSame(WifProvider::AZURE, WifProvider::detect($this->wifContext(metadata: $metadata)));
        self::assertSame([], $metadata->calls, 'no probe may run before the free file checks');
    }

    public function testGcpIsProbedBeforeAzureImds(): void
    {
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE');
        putenv('AZURE_FEDERATED_TOKEN_FILE');
        $metadata = new FakeMetadataClient([
            self::GCP_PROBE => [200, 'ok', ['Metadata-Flavor' => 'Google']],
            self::AZURE_PROBE => [200, 'ok'],
        ]);

        self::assertSame(WifProvider::GCP, WifProvider::detect($this->wifContext(metadata: $metadata)));
        self::assertCount(1, $metadata->calls);
    }

    public function testGcpProbeRejects200WithoutMetadataFlavorHeader(): void
    {
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE');
        putenv('AZURE_FEDERATED_TOKEN_FILE');
        $metadata = new FakeMetadataClient([
            self::GCP_PROBE => [200, 'captive portal'],
            self::AZURE_PROBE => [200, 'ok'],
        ]);

        self::assertSame(WifProvider::AZURE, WifProvider::detect($this->wifContext(metadata: $metadata)));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidAzureImdsAudiences(): iterable
    {
        yield 'broad ARM resource' => ['https://management.azure.com'];
        yield 'leading space' => [' api://x'];
        yield 'trailing space' => ['api://x '];
        yield 'embedded space' => ['api://x y'];
        yield 'empty api prefix' => ['api://'];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidAzureImdsAudiences')]
    public function testAzureImdsRefusesNonApiOrWhitespaceAudiences(string $audience): void
    {
        putenv('AZURE_FEDERATED_TOKEN_FILE');
        $metadata = new FakeMetadataClient([self::AZURE_TOKEN => [200, '{"access_token":"imds-jwt"}']]);

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('api://<client-id>');
        WifProvider::AZURE->fetchToken($this->wifContext(metadata: $metadata, audience: $audience));
    }

    public function testStreamWrapperTokenPathsAreRejected(): void
    {
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE=phar:///tmp/evil.phar/token');

        self::assertFalse(WifProvider::AWS->isAvailable($this->wifContext()));
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('local filesystem path');
        WifProvider::AWS->fetchToken($this->wifContext());
    }

    public function testOversizedTokenFileIsRejected(): void
    {
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE=' . $this->tempFile('wif-big', str_repeat('a', 70000)));

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('65536 byte limit');
        WifProvider::AWS->fetchToken($this->wifContext());
    }

    public function testAzureImdsIsReachedWhenOnlyItAnswers(): void
    {
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE');
        putenv('AZURE_FEDERATED_TOKEN_FILE');
        $metadata = new FakeMetadataClient([self::AZURE_PROBE => [200, 'ok']]);

        self::assertSame(WifProvider::AZURE, WifProvider::detect($this->wifContext(metadata: $metadata)));
    }

    public function testAwsIamIsNeverAutoDetected(): void
    {
        // Resolvable AWS credentials alone - a laptop with ~/.aws/credentials -
        // are too weak a signal.
        self::assertFalse(WifProvider::AWS_IAM->isAvailable($this->wifContext()));
        self::assertNotContains(WifProvider::AWS_IAM, WifProvider::probeOrder());
    }

    public function testProbeOrderPutsDeveloperLast(): void
    {
        $order = WifProvider::probeOrder();
        self::assertSame(
            [WifProvider::AWS, WifProvider::AZURE, WifProvider::KUBERNETES, WifProvider::GCP, WifProvider::DEVELOPER],
            $order,
        );
        self::assertSame(WifProvider::DEVELOPER, end($order));
    }

    public function testAutoDetectPrefersAwsAndAzureFilesOverKubernetes(): void
    {
        $k8sFile = $this->tempFile('wif-k8s', 'k8s-sa-jwt');
        $awsFile = $this->tempFile('wif-aws', 'aws-irsa-jwt');
        $azureFile = $this->tempFile('wif-azure', 'azure-aks-jwt');

        // (a) Both k8s and AWS exist -> selects aws
        putenv("AWS_WEB_IDENTITY_TOKEN_FILE={$awsFile}");
        putenv("AZURE_FEDERATED_TOKEN_FILE={$azureFile}");
        $context = $this->wifContext(k8sTokenPath: $k8sFile);
        $detectedAws = WifProvider::detect($context);
        self::assertSame(WifProvider::AWS, $detectedAws);
        self::assertSame('aws-irsa-jwt', $detectedAws->fetchToken($context));

        // (b) Both k8s and Azure exist -> selects azure
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE');
        $detectedAzure = WifProvider::detect($context);
        self::assertSame(WifProvider::AZURE, $detectedAzure);
        self::assertSame('azure-aks-jwt', $detectedAzure->fetchToken($context));

        // (c) Stale AWS & Azure paths + existing k8s -> falls back to kubernetes
        $missingDir = sys_get_temp_dir();
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE=' . $missingDir . '/nexus-wif-missing-' . uniqid());
        putenv('AZURE_FEDERATED_TOKEN_FILE=' . $missingDir . '/nexus-wif-missing-' . uniqid());
        self::assertTrue(WifProvider::KUBERNETES->isAvailable($context));
        $detectedK8s = WifProvider::detect($context);
        self::assertSame(WifProvider::KUBERNETES, $detectedK8s);
        self::assertSame('k8s-sa-jwt', $detectedK8s->fetchToken($context));
    }

    private function emptyDir(): string
    {
        $dir = sys_get_temp_dir() . '/nexus-empty-' . uniqid();
        mkdir($dir, 0o700, true);

        return $dir;
    }
}
