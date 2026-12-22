<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use GuzzleHttp\Client as GuzzleClient;
use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use WestyxNexus\CallableWifCredentialSource;
use WestyxNexus\Http\AzureEntraTokenClient;
use WestyxNexus\Http\CaBundleBuilder;
use WestyxNexus\Http\CurlSseTransport;
use WestyxNexus\Http\MetadataClient;
use WestyxNexus\Http\Transport;
use WestyxNexus\Laravel\NexusServiceProvider;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\FakeSseTransport;
use WestyxNexus\Tests\Support\TestApplication;
use WestyxNexus\WifConfig;

final class ClosedNetworkTest extends TestCase
{
    private const BASE_URL = 'https://app.nexus.internal';

    /** @var list<resource> */
    private array $processes = [];

    /** @var list<string> */
    private array $tempPaths = [];

    protected function setUp(): void
    {
        $this->clearEnv();
    }

    protected function tearDown(): void
    {
        $this->clearEnv();

        foreach ($this->processes as $process) {
            if (is_resource($process)) {
                proc_terminate($process);
                proc_close($process);
            }
        }
        $this->processes = [];

        foreach (array_reverse($this->tempPaths) as $path) {
            $this->removePath($path);
        }
        $this->tempPaths = [];
    }

    private function clearEnv(): void
    {
        foreach ([
            NexusConfig::SERVICE_ENDPOINT_ENV,
            NexusConfig::CLOSED_NETWORK_ENV,
            NexusConfig::PROXY_PORT_ENV,
            NexusConfig::PROXY_URL_ENV,
            NexusConfig::CA_CERT_ENV,
            'NO_PROXY',
            'no_proxy',
            'HTTP_PROXY',
            'HTTPS_PROXY',
            'http_proxy',
            'https_proxy',
        ] as $var) {
            putenv($var);
        }
    }

    private function makeTempDir(): string
    {
        $dir = sys_get_temp_dir() . '/nexus-closed-net-test-' . bin2hex(random_bytes(8));
        mkdir($dir, 0o700, true);
        $this->tempPaths[] = $dir;

        return $dir;
    }

    private function removePath(string $path): void
    {
        if (is_link($path) || is_file($path)) {
            @unlink($path); // nosemgrep: php.lang.security.unlink-use.unlink-use -- test cleanup removes only directories created by makeTempDir()

            return;
        }
        if (!is_dir($path)) {
            return;
        }
        $entries = scandir($path);
        if (is_array($entries)) {
            foreach ($entries as $entry) {
                if ($entry === '.' || $entry === '..') {
                    continue;
                }
                $this->removePath($path . '/' . $entry);
            }
        }
        @rmdir($path);
    }

    /**
     * Generates an ephemeral Root CA and a leaf cert for 127.0.0.1 / localhost.
     *
     * @return array{caCert: string, serverCert: string, serverKey: string, caPem: string}
     */
    private function generateCaAndServerCert(): array
    {
        if (!\extension_loaded('openssl')) {
            $this->markTestSkipped('ext-openssl is required to generate test certificates');
        }

        $dir = $this->makeTempDir();

        $caKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if (!$caKey instanceof \OpenSSLAsymmetricKey) {
            self::fail('failed to generate CA key');
        }

        $caCsr = openssl_csr_new(['commonName' => 'Westyx Nexus Test Root CA'], $caKey, ['digest_alg' => 'sha256']);
        if (!$caCsr instanceof \OpenSSLCertificateSigningRequest) {
            self::fail('failed to generate CA CSR');
        }
        // openssl_csr_new() takes $private_key by reference, which widens PHPStan's inferred type to mixed.
        if (!$caKey instanceof \OpenSSLAsymmetricKey) {
            self::fail('CA key lost type after CSR generation');
        }

        $caExtCfg = $dir . '/ca-ext.cnf';
        file_put_contents($caExtCfg, "[req]\ndistinguished_name=dn\n[dn]\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n");

        $caCertObj = openssl_csr_sign($caCsr, null, $caKey, 7, [
            'digest_alg' => 'sha256',
            'config' => $caExtCfg,
            'x509_extensions' => 'v3_ca',
        ], 1);
        if (!$caCertObj instanceof \OpenSSLCertificate) {
            self::fail('failed to sign CA certificate');
        }

        $caPem = '';
        self::assertTrue(openssl_x509_export($caCertObj, $caPem));
        self::assertIsString($caPem);

        $caCertPath = $dir . '/ca.pem';
        file_put_contents($caCertPath, $caPem);

        $srvKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if (!$srvKey instanceof \OpenSSLAsymmetricKey) {
            self::fail('failed to generate server key');
        }

        $srvKeyPem = '';
        self::assertTrue(openssl_pkey_export($srvKey, $srvKeyPem));
        self::assertIsString($srvKeyPem);
        $srvKeyPath = $dir . '/server.key';
        file_put_contents($srvKeyPath, $srvKeyPem);

        $srvExtCfg = $dir . '/srv-ext.cnf';
        file_put_contents(
            $srvExtCfg,
            "[req]\ndistinguished_name=dn\n[dn]\n[v3_srv]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
        );

        $srvCsr = openssl_csr_new(['commonName' => '127.0.0.1'], $srvKey, ['digest_alg' => 'sha256']);
        if (!$srvCsr instanceof \OpenSSLCertificateSigningRequest) {
            self::fail('failed to generate server CSR');
        }

        $srvCertObj = openssl_csr_sign($srvCsr, $caCertObj, $caKey, 7, [
            'digest_alg' => 'sha256',
            'config' => $srvExtCfg,
            'x509_extensions' => 'v3_srv',
        ], 2);
        if (!$srvCertObj instanceof \OpenSSLCertificate) {
            self::fail('failed to sign server certificate');
        }

        $srvCertPem = '';
        self::assertTrue(openssl_x509_export($srvCertObj, $srvCertPem));
        self::assertIsString($srvCertPem);
        $srvCertPath = $dir . '/server.pem';
        file_put_contents($srvCertPath, $srvCertPem);

        return [
            'caCert' => $caCertPath,
            'serverCert' => $srvCertPath,
            'serverKey' => $srvKeyPath,
            'caPem' => $caPem,
        ];
    }

    /**
     * @param list<string> $args
     */
    private function startHelper(array $args): int
    {
        if (!\function_exists('proc_open')) {
            $this->markTestSkipped('proc_open is required to run local test servers');
        }

        $script = __DIR__ . '/Support/connect-proxy-and-tls-server.php';
        $descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $process = proc_open(array_merge([PHP_BINARY, $script], $args), $descriptors, $pipes); // nosemgrep: php.lang.security.exec-use.exec-use -- test helper runs fixed local script via array argv without shell
        if (!is_resource($process)) {
            $this->markTestSkipped('could not start helper server');
        }
        $this->processes[] = $process;

        $port = trim((string) fgets($pipes[1]));
        if ($port === '' || !ctype_digit($port)) {
            $err = stream_get_contents($pipes[2]);
            $this->fail("helper server did not report a port (stderr: {$err})");
        }

        return (int) $port;
    }

    // ── Config precedence ─────────────────────────────────────────────────────

    public function testDefaultsLeaveClosedNetworkDisabled(): void
    {
        $cfg = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test');

        self::assertFalse($cfg->closedNetwork);
        self::assertSame(24790, $cfg->proxyPort);
        self::assertNull($cfg->proxyUrl());
        self::assertNull($cfg->caCertFile);
    }

    public function testEnvClosedNetworkUsesDefaultLoopbackPort(): void
    {
        putenv(NexusConfig::CLOSED_NETWORK_ENV . '=true');

        $cfg = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test');

        self::assertTrue($cfg->closedNetwork);
        self::assertSame(24790, $cfg->proxyPort);
        self::assertSame('http://127.0.0.1:24790', $cfg->proxyUrl());
    }

    public function testEnvProxyPortAndExplicitOverride(): void
    {
        putenv(NexusConfig::CLOSED_NETWORK_ENV . '=true');
        putenv(NexusConfig::PROXY_PORT_ENV . '=18080');

        $fromEnv = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test');
        self::assertSame(18080, $fromEnv->proxyPort);
        self::assertSame('http://127.0.0.1:18080', $fromEnv->proxyUrl());

        $explicit = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test', proxyPort: 19090);
        self::assertSame(19090, $explicit->proxyPort);
        self::assertSame('http://127.0.0.1:19090', $explicit->proxyUrl());
    }

    public function testProxyUrlImplicitlyEnablesProxyAndWinsOverClosedNetworkTrue(): void
    {
        putenv(NexusConfig::PROXY_URL_ENV . '=  http://wxnet-sidecar:24790  ');

        $implicit = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test');
        self::assertSame('http://wxnet-sidecar:24790', $implicit->proxyUrl());

        $withTrue = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test', closedNetwork: true);
        self::assertSame('http://wxnet-sidecar:24790', $withTrue->proxyUrl());

        $trailingSlash = new NexusConfig(
            baseUrl: self::BASE_URL,
            apiKey: 'wxs_test',
            proxyUrl: 'http://wxnet-sidecar:24790/',
        );
        self::assertSame('http://wxnet-sidecar:24790/', $trailingSlash->proxyUrl());
    }

    public function testExplicitClosedNetworkFalseDisablesEnvProxyUrlAndClosedNetwork(): void
    {
        putenv(NexusConfig::CLOSED_NETWORK_ENV . '=true');
        putenv(NexusConfig::PROXY_URL_ENV . '=http://wxnet-sidecar:24790');

        $cfg = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test', closedNetwork: false);

        self::assertFalse($cfg->closedNetwork);
        self::assertNull($cfg->proxyUrl());
    }

    public function testExplicitProxyUrlWithExplicitClosedNetworkFalseFailsClosed(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/closedNetwork|proxyUrl/i');

        new NexusConfig(
            baseUrl: self::BASE_URL,
            apiKey: 'wxs_test',
            closedNetwork: false,
            proxyUrl: 'http://wxnet-sidecar:24790',
        );
    }

    public function testEmptyAfterTrimEnvValuesAreTreatedAsUnset(): void
    {
        putenv(NexusConfig::CLOSED_NETWORK_ENV . '=   ');
        putenv(NexusConfig::PROXY_PORT_ENV . '=   ');
        putenv(NexusConfig::PROXY_URL_ENV . '=   ');
        putenv(NexusConfig::CA_CERT_ENV . '=   ');

        $cfg = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test');

        self::assertFalse($cfg->closedNetwork);
        self::assertSame(24790, $cfg->proxyPort);
        self::assertNull($cfg->proxyUrl());
        self::assertNull($cfg->caCertFile);
    }

    // ── Validation & redaction ────────────────────────────────────────────────

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidProxyUrls(): iterable
    {
        yield 'https scheme' => ['https://wxnet-sidecar:24790'];
        yield 'socks5 scheme' => ['socks5://127.0.0.1:1080'];
        yield 'missing host' => ['http://:24790'];
        yield 'non-root path' => ['http://wxnet-sidecar:24790/proxy'];
        yield 'query string' => ['http://wxnet-sidecar:24790?a=1'];
        yield 'fragment' => ['http://wxnet-sidecar:24790#frag'];
        yield 'backslash' => ['http://wxnet-sidecar\\evil:24790'];
        yield 'control char' => ["http://wxnet-sidecar:24790\r\n"];
        yield 'embedded space' => ['http://foo bar:24790'];
        yield 'port zero' => ['http://127.0.0.1:0'];
        yield 'port too high' => ['http://127.0.0.1:65536'];
        yield 'userinfo' => ['http://alice:supersecret@wxnet-sidecar:24790'];
        yield 'user only' => ['http://alice@wxnet-sidecar:24790'];
    }

    #[DataProvider('invalidProxyUrls')]
    public function testInvalidProxyUrlIsRejected(string $proxyUrl): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test', proxyUrl: $proxyUrl);
    }

    public function testProxyUrlUserinfoIsRejectedAndRedactedAcrossChannels(): void
    {
        $secretUser = 'secret_proxy_user';
        $secretPass = 'secret_proxy_pass_999';
        $badUrl = "http://{$secretUser}:{$secretPass}@wxnet-sidecar:24790";

        try {
            new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test', proxyUrl: $badUrl);
            self::fail('expected userinfo proxyUrl to be rejected');
        } catch (\InvalidArgumentException $e) {
            self::assertStringNotContainsString($secretUser, $e->getMessage());
            self::assertStringNotContainsString($secretPass, $e->getMessage());
            self::assertStringNotContainsString($secretUser, $e->getTraceAsString());
            self::assertStringNotContainsString($secretPass, $e->getTraceAsString());
        }

        putenv(NexusConfig::PROXY_URL_ENV . '=' . $badUrl);

        try {
            new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test');
            self::fail('expected env userinfo proxyUrl to be rejected');
        } catch (\InvalidArgumentException $e) {
            self::assertStringNotContainsString($secretUser, $e->getMessage());
            self::assertStringNotContainsString($secretPass, $e->getMessage());
        }
        putenv(NexusConfig::PROXY_URL_ENV);

        $valid = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test', proxyUrl: 'http://wxnet-sidecar:24790');
        self::assertStringContainsString('http://wxnet-sidecar:24790', print_r($valid, true));
        self::assertSame('http://wxnet-sidecar:24790', $valid->__debugInfo()['proxyUrl']);
        self::assertStringNotContainsString($secretPass, var_export($valid, true));
        self::assertStringNotContainsString($secretPass, serialize($valid));

        $sseWithAtPass = new CurlSseTransport('http://alice:p@ssword@wxnet-sidecar:24790');
        self::assertSame('http://(redacted)@wxnet-sidecar:24790', $sseWithAtPass->__debugInfo()['proxyUrl']);
        self::assertStringNotContainsString('p@ssword', print_r($sseWithAtPass, true));
        self::assertStringNotContainsString('ssword', print_r($sseWithAtPass, true));
        self::assertStringNotContainsString('alice', var_export($sseWithAtPass, true));
    }

    public function testNonHttpsBaseUrlWithActiveProxyFailsClosed(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/https/i');

        new NexusConfig(
            baseUrl: 'http://127.0.0.1:8080',
            apiKey: 'wxs_test',
            closedNetwork: true,
        );
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function invalidProxyPorts(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-1];
        yield 'too high' => [65536];
    }

    #[DataProvider('invalidProxyPorts')]
    public function testInvalidProxyPortIsRejectedEvenWhenProxyDisabled(int $port): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/proxyPort/i');

        new NexusConfig(
            baseUrl: self::BASE_URL,
            apiKey: 'wxs_test',
            closedNetwork: false,
            proxyPort: $port,
        );
    }

    public function testInvalidEnvProxyPortAndBoolAreRejected(): void
    {
        putenv(NexusConfig::PROXY_PORT_ENV . '=abc');

        try {
            new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test', closedNetwork: false);
            self::fail('expected invalid env proxy port to fail');
        } catch (\InvalidArgumentException $e) {
            self::assertMatchesRegularExpression('/WESTYX_PROXY_PORT/', $e->getMessage());
        }
        putenv(NexusConfig::PROXY_PORT_ENV);

        putenv(NexusConfig::CLOSED_NETWORK_ENV . '=maybe');

        try {
            new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test');
            self::fail('expected invalid env closed network bool to fail');
        } catch (\InvalidArgumentException $e) {
            self::assertMatchesRegularExpression('/WESTYX_CLOSED_NETWORK/', $e->getMessage());
        }
    }

    public function testInvalidCaCertFilesAreRejected(): void
    {
        $dir = $this->makeTempDir();

        $cases = [
            'missing' => $dir . '/missing.pem',
            'empty' => $dir . '/empty.pem',
            'comment only' => $dir . '/comment.pem',
            'malformed pem' => $dir . '/bad.pem',
            'stream wrapper' => 'php://filter/resource=' . $dir . '/empty.pem',
            'nul byte' => $dir . "/bad\0.pem",
        ];

        file_put_contents($cases['empty'], '');
        file_put_contents($cases['comment only'], "# just a comment\n");
        file_put_contents($cases['malformed pem'], "-----BEGIN CERTIFICATE-----\nnot-valid-base64\n-----END CERTIFICATE-----\n");

        foreach ($cases as $label => $path) {
            try {
                new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test', caCertFile: $path);
                self::fail("expected {$label} caCertFile to fail");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    // ── CA augmentation & symlink/permission/hash safety ──────────────────────

    public function testCaBundleBuilderMergesAndReusesContentHashedFileInPerUidDir(): void
    {
        if (!\function_exists('posix_geteuid')) {
            $this->markTestSkipped('ext-posix is required for per-UID CA directory verification');
        }

        $certs = $this->generateCaAndServerCert();
        $baseTemp = $this->makeTempDir();

        $first = CaBundleBuilder::buildMergedBundle($certs['caCert'], $baseTemp);
        $second = CaBundleBuilder::buildMergedBundle($certs['caCert'], $baseTemp);

        self::assertSame($first, $second);
        $uidDir = $baseTemp . '/westyx-nexus-ca-' . posix_geteuid();
        self::assertStringStartsWith($uidDir . '/ca-', $first);
        self::assertSame(0o700, fileperms($uidDir) & 0o777);
        self::assertSame(0o600, fileperms($first) & 0o777);

        $contents = (string) file_get_contents($first);
        self::assertStringContainsString($certs['caPem'], $contents);
        self::assertGreaterThan(strlen($certs['caPem']), strlen($contents), 'default system roots must be preserved');
    }

    public function testCaBundleBuilderFailsClosedOnTamperedDirOrFile(): void
    {
        if (!\function_exists('posix_geteuid')) {
            $this->markTestSkipped('ext-posix is required for per-UID CA directory verification');
        }

        $certs = $this->generateCaAndServerCert();

        // 1. Symlinked per-UID directory
        $base1 = $this->makeTempDir();
        $decoy = $this->makeTempDir();
        symlink($decoy, $base1 . '/westyx-nexus-ca-' . posix_geteuid());
        $this->assertThrowsInvalidArg(static fn () => CaBundleBuilder::buildMergedBundle($certs['caCert'], $base1));

        // 2. Wrong directory permissions (0755)
        $base2 = $this->makeTempDir();
        $uidDir2 = $base2 . '/westyx-nexus-ca-' . posix_geteuid();
        mkdir($uidDir2, 0o755);
        chmod($uidDir2, 0o755);
        $this->assertThrowsInvalidArg(static fn () => CaBundleBuilder::buildMergedBundle($certs['caCert'], $base2));

        // 3. Wrong file permissions (0644)
        $base3 = $this->makeTempDir();
        $merged3 = CaBundleBuilder::buildMergedBundle($certs['caCert'], $base3);
        chmod($merged3, 0o644);
        $this->assertThrowsInvalidArg(static fn () => CaBundleBuilder::buildMergedBundle($certs['caCert'], $base3));

        // 4. Tampered file content (SHA-256 mismatch)
        $base4 = $this->makeTempDir();
        $merged4 = CaBundleBuilder::buildMergedBundle($certs['caCert'], $base4);
        file_put_contents($merged4, "tampered\n", FILE_APPEND);
        chmod($merged4, 0o600);
        $this->assertThrowsInvalidArg(static fn () => CaBundleBuilder::buildMergedBundle($certs['caCert'], $base4));

        // 5. Symlinked merged CA file
        $base5 = $this->makeTempDir();
        $merged5 = CaBundleBuilder::buildMergedBundle($certs['caCert'], $base5);
        $altFile = $base5 . '/alt.pem';
        copy($merged5, $altFile);
        unlink($merged5); // nosemgrep: php.lang.security.unlink-use.unlink-use -- test replaces generated temp CA file with a symlink inside makeTempDir()
        symlink($altFile, $merged5);
        $this->assertThrowsInvalidArg(static fn () => CaBundleBuilder::buildMergedBundle($certs['caCert'], $base5));

        // 6. Missing system CA bundle
        $base6 = $this->makeTempDir();
        $this->assertThrowsInvalidArg(
            static fn () => CaBundleBuilder::buildMergedBundle($certs['caCert'], $base6, $base6 . '/no-such-ca.pem'),
        );
    }

    // ── Dual HTTP stack + real local CONNECT proxy + custom CA TLS server ─────

    public function testGuzzleSyncAndTokenExchangeTraverseConnectProxyIgnoringNoProxy(): void
    {
        if (!\extension_loaded('curl')) {
            $this->markTestSkipped('ext-curl is required for proxy tunneling tests');
        }

        $certs = $this->generateCaAndServerCert();
        $proxyLog = $this->makeTempDir() . '/connect.log';

        $tlsPort = $this->startHelper(['tls', $certs['serverCert'], $certs['serverKey'], 'sync']);
        $proxyPort = $this->startHelper(['proxy', $proxyLog]);

        // Ambient NO_PROXY=* must NOT bypass explicit Nexus proxy.
        putenv('NO_PROXY=*');
        putenv('no_proxy=*');

        $client = NexusClient::create(new NexusConfig(
            baseUrl: "https://127.0.0.1:{$tlsPort}",
            wif: new WifConfig(
                credentialSource: CallableWifCredentialSource::oidc(static fn (): string => 'oidc-jwt'),
            ),
            proxyUrl: "http://127.0.0.1:{$proxyPort}",
            caCertFile: $certs['caCert'],
        ));

        self::assertSame('ok', $client->getConfig('tunnel'));
        self::assertSame('s3cr3t', $client->getSecret('api_secret'));
        self::assertTrue($client->getFlag('wxnet_enabled'));

        $logged = (string) file_get_contents($proxyLog);
        self::assertStringContainsString("127.0.0.1:{$tlsPort}", $logged);
        $client->close();
    }

    public function testStandaloneCaCertWorksWithoutProxy(): void
    {
        $certs = $this->generateCaAndServerCert();
        $tlsPort = $this->startHelper(['tls', $certs['serverCert'], $certs['serverKey'], 'sync']);

        $client = NexusClient::create(new NexusConfig(
            baseUrl: "https://127.0.0.1:{$tlsPort}",
            apiKey: 'wxs_test',
            caCertFile: $certs['caCert'],
        ));

        self::assertSame('ok', $client->getConfig('tunnel'));
        $client->close();
    }

    public function testCurlSseTransportTraversesConnectProxyIgnoringNoProxy(): void
    {
        if (!\extension_loaded('curl')) {
            $this->markTestSkipped('ext-curl is required for CurlSseTransport');
        }

        $certs = $this->generateCaAndServerCert();
        $proxyLog = $this->makeTempDir() . '/sse-connect.log';

        $tlsPort = $this->startHelper(['tls', $certs['serverCert'], $certs['serverKey'], 'stream']);
        $proxyPort = $this->startHelper(['proxy', $proxyLog]);

        putenv('NO_PROXY=*');
        putenv('no_proxy=*');

        $mergedCa = CaBundleBuilder::buildMergedBundle($certs['caCert']);
        $sse = new CurlSseTransport("http://127.0.0.1:{$proxyPort}", $mergedCa);
        $lines = [];
        $response = $sse->stream(
            "https://127.0.0.1:{$tlsPort}/v1/stream",
            ['X-Nexus-API-Key' => 'wxs_test'],
            5,
            5,
            static function (string $line) use (&$lines): void {
                $lines[] = $line;
            },
        );

        self::assertSame(200, $response->status);
        self::assertContains('event: resync', $lines);
        self::assertContains('event: flag.toggled', $lines);
        self::assertStringContainsString("127.0.0.1:{$tlsPort}", (string) file_get_contents($proxyLog));
    }

    public function testUnsupportedPsr18ClientFailsClosedWithActiveProxyOrCa(): void
    {
        $certs = $this->generateCaAndServerCert();
        $unsupported = new class () implements ClientInterface {
            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                throw new \RuntimeException('should not be called');
            }
        };

        $ref = new \ReflectionMethod(Transport::class, 'hardenDiscoveredClient');

        $this->assertThrowsInvalidArg(static fn () => $ref->invoke(null, $unsupported, 'http://127.0.0.1:24790', null));
        $this->assertThrowsInvalidArg(static fn () => $ref->invoke(null, $unsupported, null, $certs['caCert']));
        self::assertSame($unsupported, $ref->invoke(null, $unsupported, null, null));
    }

    public function testSymfonyPsr18ClientReceivesProxyNoProxyAndCaOptions(): void
    {
        if (!class_exists('Symfony\\Component\\HttpClient\\Psr18Client')) {
            eval('namespace Symfony\\Component\\HttpClient; final class Psr18Client implements \\Psr\\Http\\Client\\ClientInterface {
                /** @var array<string, mixed> */
                public array $capturedOptions = [];
                public function sendRequest(\\Psr\\Http\\Message\\RequestInterface $request): \\Psr\\Http\\Message\\ResponseInterface {
                    throw new \\RuntimeException("not used");
                }
                /** @param array<string, mixed> $options */
                public function withOptions(array $options): self {
                    $clone = clone $this;
                    $clone->capturedOptions = $options;
                    return $clone;
                }
            }');
        }

        $class = implode('\\', ['Symfony', 'Component', 'HttpClient', 'Psr18Client']);
        if (!class_exists($class)) {
            self::fail('failed to declare Symfony Psr18Client test double');
        }
        // @phpstan-ignore argument.type (symfony/http-client is intentionally absent from require-dev; class is declared dynamically above)
        $stub = (new \ReflectionClass($class))->newInstance();
        self::assertInstanceOf(ClientInterface::class, $stub);
        $ref = new \ReflectionMethod(Transport::class, 'hardenDiscoveredClient');

        $hardened = $ref->invoke(null, $stub, 'http://127.0.0.1:24790', '/tmp/merged-ca.pem');
        self::assertIsObject($hardened);
        self::assertTrue(property_exists($hardened, 'capturedOptions'));
        self::assertSame([
            'max_redirects' => 0,
            'timeout' => 30,
            'proxy' => 'http://127.0.0.1:24790',
            'no_proxy' => '',
            'cafile' => '/tmp/merged-ca.pem',
        ], $hardened->capturedOptions);
    }

    // ── Fail-closed injected client / SseTransport guard ──────────────────────

    public function testInjectedClientOrSseTransportFailsClosedWhenProxyOrCaActive(): void
    {
        $certs = $this->generateCaAndServerCert();
        $guzzle = new GuzzleClient();
        $fakeSse = new FakeSseTransport([]);

        $withProxy = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test', closedNetwork: true);
        $withCa = new NexusConfig(baseUrl: self::BASE_URL, apiKey: 'wxs_test', caCertFile: $certs['caCert']);

        $this->assertThrowsInvalidArg(static fn () => NexusClient::create($withProxy, http: $guzzle));
        $this->assertThrowsInvalidArg(static fn () => NexusClient::create($withProxy, sseTransport: $fakeSse));
        $this->assertThrowsInvalidArg(static fn () => NexusClient::create($withCa, http: $guzzle));
        $this->assertThrowsInvalidArg(static fn () => NexusClient::create($withCa, sseTransport: $fakeSse));
        $this->assertThrowsInvalidArg(static fn () => Transport::discover(self::BASE_URL, $guzzle, null, null, 'http://127.0.0.1:24790', null));
        $this->assertThrowsInvalidArg(static fn () => Transport::discover(self::BASE_URL, $guzzle, null, null, null, $certs['caCert']));
    }

    public function testInjectedClientAndSseTransportAllowedWhenProxyInactiveAndPortSet(): void
    {
        $syncBody = (string) json_encode([
            'key_type' => 'sk',
            'service_kind' => 'backend',
            'configs' => [],
            'secrets' => [],
            'flags' => [],
        ], JSON_THROW_ON_ERROR);

        $mock = new \GuzzleHttp\Handler\MockHandler([new \GuzzleHttp\Psr7\Response(200, [], $syncBody)]);
        $guzzle = new GuzzleClient(['handler' => \GuzzleHttp\HandlerStack::create($mock)]);
        $fakeSse = new FakeSseTransport([]);

        $cfg = new NexusConfig(
            baseUrl: self::BASE_URL,
            apiKey: 'wxs_test',
            closedNetwork: false,
            proxyPort: 18080,
        );

        $client = NexusClient::create($cfg, http: $guzzle, sseTransport: $fakeSse);
        $client->close();
        $this->addToAssertionCount(1);
    }

    // ── WIF isolation ─────────────────────────────────────────────────────────

    public function testMetadataAndEntraClientsIgnoreNexusClosedNetworkEnv(): void
    {
        // Point Nexus proxy env at a closed port; direct loopback requests must still succeed.
        putenv(NexusConfig::CLOSED_NETWORK_ENV . '=true');
        putenv(NexusConfig::PROXY_URL_ENV . '=http://127.0.0.1:1');
        putenv(NexusConfig::CA_CERT_ENV . '=/nonexistent/ca.pem');

        $certs = $this->generateCaAndServerCert();
        $port = $this->startHelper(['tls', $certs['serverCert'], $certs['serverKey'], 'sync']);

        $meta = new MetadataClient();
        [$status] = $meta->request('GET', "http://127.0.0.1:{$port}/metadata", [], 1);
        // Server speaks TLS so HTTP status is 0, proving it dialed directly rather than crashing on Nexus config/CA.
        self::assertSame(0, $status);

        $entra = new AzureEntraTokenClient();
        self::assertInstanceOf(AzureEntraTokenClient::class, $entra);
    }

    // ── Laravel provider ──────────────────────────────────────────────────────

    public function testLaravelProviderWiresClosedNetworkConfigAndRejectsInvalidValues(): void
    {
        $certs = $this->generateCaAndServerCert();

        $app = new TestApplication();
        $app->instance('config', new Repository([
            'nexus' => [
                'base_url' => self::BASE_URL,
                'api_key' => 'wxs_test',
                'closed_network' => true,
                'proxy_port' => 19443,
                'proxy_url' => 'http://wxnet-sidecar:19443',
                'ca_cert_file' => $certs['caCert'],
            ],
        ]));
        $provider = new NexusServiceProvider($app);
        $build = new \ReflectionMethod($provider, 'buildConfig');
        $cfg = $build->invoke($provider, $app);
        self::assertInstanceOf(NexusConfig::class, $cfg);
        self::assertTrue($cfg->closedNetwork);
        self::assertSame(19443, $cfg->proxyPort);
        self::assertSame('http://wxnet-sidecar:19443', $cfg->proxyUrl());
        self::assertSame($certs['caCert'], $cfg->caCertFile);

        $badApp = new TestApplication();
        $badApp->instance('config', new Repository([
            'nexus' => [
                'base_url' => self::BASE_URL,
                'api_key' => 'wxs_test',
                'proxy_port' => 'not-an-int',
            ],
        ]));
        $this->assertThrowsInvalidArg(static fn () => $build->invoke($provider, $badApp));
    }

    /**
     * @param callable(): mixed $fn
     */
    private function assertThrowsInvalidArg(callable $fn): void
    {
        try {
            $fn();
            self::fail('expected InvalidArgumentException');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
    }
}
