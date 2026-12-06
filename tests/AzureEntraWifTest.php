<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Http\AzureEntraTokenClient;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\FakeMetadataClient;
use WestyxNexus\WifProvider;

final class AzureEntraWifTest extends ClientTestCase
{
    private const TENANT_ID = '11111111-2222-3333-4444-555555555555';

    private const CLIENT_ID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

    private const AUDIENCE = 'api://99999999-8888-7777-6666-555555555555';

    /** @var list<string> */
    private array $tempFiles = [];

    /** @var list<resource> */
    private array $processes = [];

    protected function tearDown(): void
    {
        parent::tearDown();
        foreach ($this->processes as $process) {
            if (is_resource($process)) {
                proc_terminate($process);
                proc_close($process);
            }
        }
        $this->processes = [];

        foreach ($this->tempFiles as $file) {
            @unlink($file);
        }
        $this->tempFiles = [];

        putenv('AWS_WEB_IDENTITY_TOKEN_FILE');
        putenv('AZURE_FEDERATED_TOKEN_FILE');
        putenv('AZURE_CLIENT_ID');
        putenv('AZURE_TENANT_ID');
        putenv('AZURE_AUTHORITY_HOST');
    }

    private function tempFile(string $prefix, string $contents = ''): string
    {
        $file = (string) tempnam(sys_get_temp_dir(), $prefix);
        file_put_contents($file, $contents);
        $this->tempFiles[] = $file;

        return $file;
    }

    /**
     * @return array{0: string, 1: string} [url, recordFile]
     */
    private function startEntraServer(string $mode, string $extra = ''): array
    {
        if (!\function_exists('proc_open')) {
            $this->markTestSkipped('proc_open is required to run the local Entra test server');
        }

        $recordFile = $this->tempFile('entra-rec', '');
        $script = __DIR__ . '/Support/entra-server.php';
        $descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];

        $cmd = [PHP_BINARY, $script, $mode, $recordFile];
        if ($extra !== '') {
            $cmd[] = $extra;
        }

        $process = proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($process)) {
            $this->markTestSkipped('could not start local Entra test server');
        }
        $this->processes[] = $process;

        $port = trim((string) fgets($pipes[1]));
        if ($port === '' || !ctype_digit($port)) {
            $this->markTestSkipped('local Entra test server did not report a port');
        }

        return ["http://127.0.0.1:{$port}", $recordFile];
    }

    /**
     * @return list<array{method: string, path: string, headers: array<string, string>, body: string}>
     */
    private function readRecordedRequests(string $recordFile): array
    {
        $raw = (string) file_get_contents($recordFile);
        if ($raw === '') {
            return [];
        }

        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);

        /** @var list<array{method: string, path: string, headers: array<string, string>, body: string}> $decoded */
        return $decoded;
    }

    /**
     * @param array{method: string, path: string, headers: array<string, string>, body: string} $req
     */
    private function assertEntraRequest(array $req, string $assertion): void
    {
        self::assertSame('POST', $req['method']);
        self::assertSame('/' . self::TENANT_ID . '/oauth2/v2.0/token', $req['path']);
        self::assertStringStartsWith('application/x-www-form-urlencoded', $req['headers']['content-type'] ?? '');
        self::assertSame('application/json', $req['headers']['accept'] ?? '');

        parse_str($req['body'], $form);
        self::assertSame('client_credentials', $form['grant_type'] ?? null);
        self::assertSame(self::CLIENT_ID, $form['client_id'] ?? null);
        self::assertSame(AzureEntraTokenClient::CLIENT_ASSERTION_TYPE, $form['client_assertion_type'] ?? null);
        self::assertSame($assertion, $form['client_assertion'] ?? null);
        self::assertSame(self::AUDIENCE . '/.default', $form['scope'] ?? null);
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function transportModes(): iterable
    {
        yield 'ext-curl' => [false];
        yield 'stream fallback' => [true];
    }

    #[DataProvider('transportModes')]
    public function testHappyPathAndKubeletTokenRotation(bool $forceStream): void
    {
        [$url, $recordFile] = $this->startEntraServer('ok');
        $tokenFile = $this->tempFile('wif-azure', "aks-federated-jwt-1\n");

        putenv("AZURE_FEDERATED_TOKEN_FILE={$tokenFile}");
        putenv('AZURE_CLIENT_ID=' . self::CLIENT_ID);
        putenv('AZURE_TENANT_ID=' . self::TENANT_ID);
        putenv("AZURE_AUTHORITY_HOST={$url}/");

        $metadata = new FakeMetadataClient();
        $context = $this->wifContext(
            metadata: $metadata,
            audience: self::AUDIENCE . '/',
            entraTokenClient: new AzureEntraTokenClient($forceStream),
            allowLoopbackEntraHttp: true,
        );

        $cred1 = WifProvider::AZURE->resolve($context);
        self::assertSame(['oidc_token' => 'entra-v2-access-token-1'], $cred1->payload());
        self::assertSame([], $metadata->calls, 'IMDS must not be called when AZURE_FEDERATED_TOKEN_FILE is set');

        // Simulate kubelet rotating the projected token file.
        file_put_contents($tokenFile, 'aks-federated-jwt-2');

        $cred2 = WifProvider::AZURE->resolve($context);
        self::assertSame(['oidc_token' => 'entra-v2-access-token-2'], $cred2->payload());

        $recorded = $this->readRecordedRequests($recordFile);
        self::assertCount(2, $recorded);
        $this->assertEntraRequest($recorded[0], 'aks-federated-jwt-1');
        $this->assertEntraRequest($recorded[1], 'aks-federated-jwt-2');
    }

    public function testAutoDetectRoutesThroughEntraExchange(): void
    {
        [$url, $recordFile] = $this->startEntraServer('ok');
        $k8sFile = $this->tempFile('wif-k8s', "k8s-sa-jwt\n");
        $tokenFile = $this->tempFile('wif-azure', "aks-auto-jwt\n");

        putenv("AZURE_FEDERATED_TOKEN_FILE={$tokenFile}");
        putenv('AZURE_CLIENT_ID=' . self::CLIENT_ID);
        putenv('AZURE_TENANT_ID=' . self::TENANT_ID);
        putenv("AZURE_AUTHORITY_HOST={$url}");

        $context = $this->wifContext(
            audience: self::AUDIENCE,
            allowLoopbackEntraHttp: true,
            k8sTokenPath: $k8sFile,
        );

        $detected = WifProvider::detect($context);
        self::assertSame(WifProvider::AZURE, $detected);

        $cred = $detected->resolve($context);
        self::assertSame(['oidc_token' => 'entra-v2-access-token-1'], $cred->payload());

        $recorded = $this->readRecordedRequests($recordFile);
        self::assertCount(1, $recorded);
        $this->assertEntraRequest($recorded[0], 'aks-auto-jwt');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nonApiAudiences(): iterable
    {
        yield 'empty' => [''];
        yield 'default audience' => [WifProvider::DEFAULT_AUDIENCE];
        yield 'broad ARM resource' => ['https://management.azure.com'];
    }

    #[DataProvider('nonApiAudiences')]
    public function testBackwardCompatDirectPathWithoutApiAudience(string $audience): void
    {
        $tokenFile = $this->tempFile('wif-azure', "direct-aks-jwt\n");
        putenv("AZURE_FEDERATED_TOKEN_FILE={$tokenFile}");
        putenv('AZURE_CLIENT_ID');
        putenv('AZURE_TENANT_ID');
        putenv('AZURE_AUTHORITY_HOST');

        $context = $this->wifContext(audience: $audience);
        $detected = WifProvider::detect($context);
        self::assertSame(WifProvider::AZURE, $detected);
        self::assertSame('direct-aks-jwt', $detected->fetchToken($context));
    }

    /**
     * @return iterable<string, array{string, string, string, string}>
     */
    public static function missingEnvVarCases(): iterable
    {
        yield 'missing client id' => ['', 'tenant-1', 'https://login.microsoftonline.com/', 'AZURE_CLIENT_ID'];
        yield 'missing tenant id' => ['client-1', '', 'https://login.microsoftonline.com/', 'AZURE_TENANT_ID'];
        yield 'missing authority host' => ['client-1', 'tenant-1', '', 'AZURE_AUTHORITY_HOST'];
    }

    #[DataProvider('missingEnvVarCases')]
    public function testMissingEnvVarsFailWithActionableMessage(
        string $clientId,
        string $tenantId,
        string $authority,
        string $expectedEnv,
    ): void {
        putenv('AZURE_FEDERATED_TOKEN_FILE=' . $this->tempFile('wif-azure', 'aks-jwt'));
        putenv("AZURE_CLIENT_ID={$clientId}");
        putenv("AZURE_TENANT_ID={$tenantId}");
        putenv("AZURE_AUTHORITY_HOST={$authority}");

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage($expectedEnv);
        WifProvider::AZURE->fetchToken($this->wifContext(audience: 'api://app-id'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidApiAudiences(): iterable
    {
        yield 'empty id' => ['api://'];
        yield 'slashes only' => ['api:///'];
        yield 'leading space' => [' api://x'];
        yield 'trailing space' => ['api://x '];
        yield 'embedded space' => ['api://x y'];
        yield 'query string' => ['api://x?a=1'];
        yield 'fragment' => ['api://x#frag'];
        yield 'newline' => ["api://x\n"];
    }

    #[DataProvider('invalidApiAudiences')]
    public function testInvalidApiAudienceIsRejected(string $badAudience): void
    {
        putenv('AZURE_FEDERATED_TOKEN_FILE=' . $this->tempFile('wif-azure', 'aks-jwt'));
        putenv('AZURE_CLIENT_ID=client-1');
        putenv('AZURE_TENANT_ID=tenant-1');
        putenv('AZURE_AUTHORITY_HOST=https://login.microsoftonline.com/');

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('api://<client-id>');
        WifProvider::AZURE->fetchToken($this->wifContext(audience: $badAudience));
    }

    public function testValidateAuthorityHostValidHttpsUrls(): void
    {
        self::assertSame(
            'https://login.microsoftonline.com',
            AzureEntraTokenClient::validateAuthorityHost('https://login.microsoftonline.com'),
        );
        self::assertSame(
            'https://login.microsoftonline.com',
            AzureEntraTokenClient::validateAuthorityHost('https://login.microsoftonline.com/'),
        );
        self::assertSame(
            'https://login.microsoftonline.us:443',
            AzureEntraTokenClient::validateAuthorityHost('https://login.microsoftonline.us:443/'),
        );
        self::assertSame(
            'https://login.chinacloudapi.cn',
            AzureEntraTokenClient::validateAuthorityHost('  https://login.chinacloudapi.cn/  '),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidAuthorityHosts(): iterable
    {
        yield 'empty' => [''];
        yield 'whitespace' => ['   '];
        yield 'http public' => ['http://login.microsoftonline.com'];
        yield 'http loopback ipv4 in prod' => ['http://127.0.0.1:8080'];
        yield 'http localhost in prod' => ['http://localhost:8080'];
        yield 'http loopback ipv6 in prod' => ['http://[::1]:8080'];
        yield 'ftp scheme' => ['ftp://login.microsoftonline.com'];
        yield 'file scheme' => ['file:///etc/passwd'];
        yield 'userinfo credentials' => ['https://user:supersecret@login.microsoftonline.com'];
        yield 'query string' => ['https://login.microsoftonline.com?token=supersecret'];
        yield 'bare question mark' => ['https://login.microsoftonline.com?'];
        yield 'fragment' => ['https://login.microsoftonline.com#supersecret'];
        yield 'bare hash' => ['https://login.microsoftonline.com#'];
        yield 'non-root path' => ['https://login.microsoftonline.com/evil/path'];
        yield 'double slash path' => ['https://login.microsoftonline.com//'];
        yield 'missing host' => ['https://'];
        yield 'missing host with port' => ['https://:443'];
        yield 'malformed url' => ['://bad-url'];
        yield 'backslash' => ['https://login.microsoftonline.com\\@evil.com'];
        yield 'control char' => ["https://login.microsoftonline.com\r\nX-Test: 1"];
    }

    #[DataProvider('invalidAuthorityHosts')]
    public function testValidateAuthorityHostRejectsInvalidAndRedactsSecrets(string $bad): void
    {
        try {
            AzureEntraTokenClient::validateAuthorityHost($bad, false);
            self::fail("expected NexusException for authority host: {$bad}");
        } catch (NexusException $e) {
            self::assertStringContainsString('AZURE_AUTHORITY_HOST', $e->getMessage());
            self::assertStringNotContainsString('supersecret', $e->getMessage());
        }
    }

    public function testValidateAuthorityHostLoopbackSeam(): void
    {
        self::assertSame(
            'http://127.0.0.1:12345',
            AzureEntraTokenClient::validateAuthorityHost('http://127.0.0.1:12345/', true),
        );
        self::assertSame(
            'http://localhost:8080',
            AzureEntraTokenClient::validateAuthorityHost('http://localhost:8080', true),
        );
        self::assertSame(
            'http://[::1]:8080',
            AzureEntraTokenClient::validateAuthorityHost('http://[::1]:8080/', true),
        );

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('must use https');
        AzureEntraTokenClient::validateAuthorityHost('http://login.microsoftonline.com', true);
    }

    public function testValidateTenantIdAndClientId(): void
    {
        foreach ([self::TENANT_ID, 'contoso.onmicrosoft.com', 'common'] as $goodTenant) {
            self::assertSame($goodTenant, AzureEntraTokenClient::validateTenantId($goodTenant));
        }

        $badTenants = [
            '',
            '   ',
            '.',
            '..',
            '../other',
            'tenant/other',
            'tenant\\evil',
            'tenant%2fother',
            'tenant?a=1',
            'tenant#frag',
            'tenant id',
            '.leading',
            'trailing.',
            'a..b',
            str_repeat('a', 256),
        ];
        foreach ($badTenants as $bad) {
            try {
                AzureEntraTokenClient::validateTenantId($bad);
                self::fail("expected NexusException for tenant id: {$bad}");
            } catch (NexusException $e) {
                self::assertStringContainsString('AZURE_TENANT_ID', $e->getMessage());
            }
        }

        self::assertSame(self::CLIENT_ID, AzureEntraTokenClient::validateClientId(' ' . self::CLIENT_ID . ' '));

        $badClients = ['', '  ', 'id with space', "id\nnewline", "id\x7fctrl", str_repeat('a', 256)];
        foreach ($badClients as $bad) {
            try {
                AzureEntraTokenClient::validateClientId($bad);
                self::fail("expected NexusException for client id: {$bad}");
            } catch (NexusException $e) {
                self::assertStringContainsString('AZURE_CLIENT_ID', $e->getMessage());
            }
        }
    }

    public function testValidateOidcTokenRejectsEmptyAndInvalidCharactersWithoutLeaking(): void
    {
        self::assertSame('hdr.payload.sig', AzureEntraTokenClient::validateOidcToken("  hdr.payload.sig\n"));

        foreach (['', " \n\t ", 'hdr.secret token.sig', "hdr.secret\n.sig"] as $bad) {
            try {
                AzureEntraTokenClient::validateOidcToken($bad);
                self::fail('expected NexusException for invalid OIDC token');
            } catch (NexusException $e) {
                self::assertStringNotContainsString('secret', $e->getMessage());
            }
        }
    }

    #[DataProvider('transportModes')]
    public function testNon2xxRedactsBodyAndClientAssertion(bool $forceStream): void
    {
        $secretAssertion = 'hdr.super-secret-assertion.sig';
        $secretBodyLeak = 'AADSTS70021-sensitive-echo-do-not-leak';
        $tokenFile = $this->tempFile('wif-azure', $secretAssertion);

        putenv("AZURE_FEDERATED_TOKEN_FILE={$tokenFile}");
        putenv('AZURE_CLIENT_ID=client-1');
        putenv('AZURE_TENANT_ID=tenant-1');

        foreach ([400, 401, 500] as $status) {
            [$url] = $this->startEntraServer("status:{$status}", $secretBodyLeak);
            putenv("AZURE_AUTHORITY_HOST={$url}");

            $context = $this->wifContext(
                audience: 'api://app-1',
                entraTokenClient: new AzureEntraTokenClient($forceStream),
                allowLoopbackEntraHttp: true,
            );

            try {
                WifProvider::AZURE->fetchToken($context);
                self::fail("expected NexusException for HTTP {$status}");
            } catch (NexusException $e) {
                self::assertStringContainsString((string) $status, $e->getMessage());
                self::assertStringNotContainsString($secretBodyLeak, $e->getMessage());
                self::assertStringNotContainsString($secretAssertion, $e->getMessage());
            }
        }
    }

    #[DataProvider('transportModes')]
    public function testRefusesRedirectAndNeverForwardsAssertion(bool $forceStream): void
    {
        $secretAssertion = 'hdr.redirect-secret.sig';
        $tokenFile = $this->tempFile('wif-azure', $secretAssertion);

        [$sinkUrl, $sinkRecord] = $this->startEntraServer('sink');
        [$entraUrl] = $this->startEntraServer('redirect', $sinkUrl . '/steal');

        putenv("AZURE_FEDERATED_TOKEN_FILE={$tokenFile}");
        putenv('AZURE_CLIENT_ID=client-1');
        putenv('AZURE_TENANT_ID=tenant-1');
        putenv("AZURE_AUTHORITY_HOST={$entraUrl}");

        $context = $this->wifContext(
            audience: 'api://app-1',
            entraTokenClient: new AzureEntraTokenClient($forceStream),
            allowLoopbackEntraHttp: true,
        );

        try {
            WifProvider::AZURE->fetchToken($context);
            self::fail('expected NexusException on 307 redirect');
        } catch (NexusException $e) {
            self::assertStringContainsString('307', $e->getMessage());
            self::assertStringNotContainsString($secretAssertion, $e->getMessage());
        }

        self::assertSame([], $this->readRecordedRequests($sinkRecord), 'redirect target must never be contacted');
    }

    #[DataProvider('transportModes')]
    public function testBodySizeCapAndMalformedResponses(bool $forceStream): void
    {
        $tokenFile = $this->tempFile('wif-azure', 'aks-jwt');
        putenv("AZURE_FEDERATED_TOKEN_FILE={$tokenFile}");
        putenv('AZURE_CLIENT_ID=client-1');
        putenv('AZURE_TENANT_ID=tenant-1');

        foreach (['oversize' => '65536 byte limit', 'badjson' => 'decode', 'empty_token' => 'empty access_token'] as $mode => $expectedMessage) {
            [$url] = $this->startEntraServer($mode);
            putenv("AZURE_AUTHORITY_HOST={$url}");

            $context = $this->wifContext(
                audience: 'api://app-1',
                entraTokenClient: new AzureEntraTokenClient($forceStream),
                allowLoopbackEntraHttp: true,
            );

            try {
                WifProvider::AZURE->fetchToken($context);
                self::fail("expected NexusException for mode {$mode}");
            } catch (NexusException $e) {
                self::assertStringContainsString($expectedMessage, $e->getMessage());
            }
        }
    }

    public function testConnectionFailureDoesNotLeakAssertion(): void
    {
        $secretAssertion = 'hdr.conn-fail-secret.sig';
        $client = new AzureEntraTokenClient();

        try {
            // Port 1 on loopback is closed and fails immediately.
            $client->exchange('http://127.0.0.1:1', 'tenant-1', 'client-1', 'api://app-1', $secretAssertion);
            self::fail('expected NexusException on connection failure');
        } catch (NexusException $e) {
            self::assertStringContainsString('failed', $e->getMessage());
            self::assertStringNotContainsString($secretAssertion, $e->getMessage());
        }
    }

    public function testCloneIsBlocked(): void
    {
        $client = new AzureEntraTokenClient();
        self::assertSame([], $client->__serialize());

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('cannot be cloned');
        $_ = clone $client;
    }

    public function testUnserializeIsBlocked(): void
    {
        $client = new AzureEntraTokenClient();

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('cannot be unserialized');
        $client->__unserialize([]);
    }
}
