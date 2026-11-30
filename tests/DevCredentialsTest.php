<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use PHPUnit\Framework\TestCase;
use WestyxNexus\DevCredentials;
use WestyxNexus\Exceptions\NexusDeveloperCredentialsException;
use WestyxNexus\Exceptions\NexusException;

/**
 * The developer provider's discovery.
 *
 * `dev-credentials.json` is a cross-repo contract: the Westyx CLI writes it and
 * every SDK reads it, so the golden fixture below - produced by running the
 * CLI's own writer - is what catches a renamed key. This package cannot import
 * the CLI's Go package, so its field names are a hand-maintained copy.
 */
final class DevCredentialsTest extends TestCase
{
    private const ENDPOINT = 'https://swift-ocean-a5rx7.westyx.dev';

    private string $dir;

    protected function setUp(): void
    {
        parent::setUp();
        $this->dir = sys_get_temp_dir() . '/nexus-devcreds-' . uniqid();
        mkdir($this->dir, 0o700, true);
        putenv('WESTYX_DEV_TOKEN');
    }

    protected function tearDown(): void
    {
        parent::tearDown();
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->dir);
        putenv('WESTYX_DEV_TOKEN');
    }

    private function write(string $contents, int $mode = 0o600): void
    {
        $path = $this->dir . '/dev-credentials.json';
        file_put_contents($path, $contents);
        chmod($path, $mode);
    }

    /** @param list<array<string, mixed>> $entries */
    private function document(array $entries, int $version = 1): string
    {
        return json_encode(['version' => $version, 'credentials' => $entries], JSON_THROW_ON_ERROR);
    }

    /** @return array<string, mixed> */
    private function entry(string $endpoint, string $token, int $expiresInSeconds, string $name = 'my-api'): array
    {
        return [
            'service_id' => 'svc-1',
            'service_name' => $name,
            'tenant_id' => '',
            'project_id' => '',
            'endpoint' => $endpoint,
            'token' => $token,
            'expires_at' => gmdate('Y-m-d\TH:i:s\Z', time() + $expiresInSeconds),
            'environments' => null,
        ];
    }

    private function creds(): DevCredentials
    {
        return new DevCredentials($this->dir);
    }

    // ── the CLI's own output ──────────────────────────────────────────────────

    public function testTheGoldenFixtureTheCliWroteIsReadFieldForField(): void
    {
        $golden = (string) file_get_contents(__DIR__ . '/fixtures/dev-credentials.golden.json');
        $this->write($golden);

        // Far past the fixture's fixed expiry, so this asserts the parse rather
        // than the clock: the entry is found and reported as expired.
        $creds = $this->creds();
        self::assertTrue($creds->hasCredentialFor(self::ENDPOINT));

        try {
            $creds->credentialFor(self::ENDPOINT, time());
            self::fail('the fixture is expired; an expiry error was expected');
        } catch (NexusDeveloperCredentialsException $e) {
            self::assertStringContainsString('my-backend-api-1', $e->getMessage());
            self::assertStringContainsString('westyx dev setup', $e->getMessage());
        }
    }

    public function testAnEntryWithANumericOffsetIsTheSameInstantAsOneWithZ(): void
    {
        // Go marshals time.Time as RFC 3339 keeping the writer's offset, so both
        // forms arrive in practice. The assertion that catches a reader
        // rewritten to compare strings.
        $utc = $this->entry(self::ENDPOINT, 't', 3600);
        $utc['expires_at'] = '2030-06-01T10:30:45Z';
        $this->write($this->document([$utc]));
        $withZ = $this->creds()->credentialFor(self::ENDPOINT, 0)->expiresAt();

        $offset = $this->entry(self::ENDPOINT, 't', 3600);
        $offset['expires_at'] = '2030-06-01T12:30:45+02:00';
        $this->write($this->document([$offset]));
        $withOffset = $this->creds()->credentialFor(self::ENDPOINT, 0)->expiresAt();

        self::assertSame($withZ, $withOffset);
    }

    public function testFractionalSecondsAreAccepted(): void
    {
        // createFromFormat(RFC3339) returns false on these, which would report
        // "no developer credential" while a valid one sits on disk.
        $entry = $this->entry(self::ENDPOINT, 'tok', 3600);
        $entry['expires_at'] = '2030-06-01T12:30:45.123456789+02:00';
        $this->write($this->document([$entry]));

        self::assertSame('tok', $this->creds()->credentialFor(self::ENDPOINT, 0)->token());
    }

    // ── selection ─────────────────────────────────────────────────────────────

    public function testTheSessionTokenIsAdoptedDirectly(): void
    {
        $this->write($this->document([$this->entry(self::ENDPOINT, 'session-jwt', 3600)]));

        $credential = $this->creds()->credentialFor(self::ENDPOINT, time());
        self::assertTrue($credential->isSession());
        self::assertSame('session-jwt', $credential->token());
    }

    public function testTheLongestLivedMatchingEntryWins(): void
    {
        $this->write($this->document([
            $this->entry(self::ENDPOINT, 'older', 600),
            $this->entry(self::ENDPOINT, 'newer', 7200),
        ]));

        self::assertSame('newer', $this->creds()->credentialFor(self::ENDPOINT, time())->token());
    }

    public function testAnEntryForAnotherServiceIsNotSelected(): void
    {
        $this->write($this->document([$this->entry('https://other.westyx.dev', 'tok', 3600)]));

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('no developer credentials for');
        $this->creds()->credentialFor(self::ENDPOINT, time());
    }

    /**
     * What identifies a service is the host and a non-default port. `parse_url`
     * normalises neither, so both are normalised by the reader.
     */
    public function testTheEndpointIsMatchedOnHostAndNormalisedPort(): void
    {
        $this->write($this->document([$this->entry('HTTPS://Swift-Ocean-A5RX7.Westyx.Dev:443/', 'tok', 3600)]));
        self::assertSame('tok', $this->creds()->credentialFor(self::ENDPOINT, time())->token());
    }

    public function testTwoLocalServicesOnDifferentPortsAreToldApart(): void
    {
        $this->write($this->document([$this->entry('http://127.0.0.1:8443', 'eight', 3600)]));

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('no developer credentials for');
        $this->creds()->credentialFor('http://127.0.0.1:9443', time());
    }

    // ── expiry ────────────────────────────────────────────────────────────────

    public function testAnExpiredEntryNamesTheServiceAndTheRenewCommand(): void
    {
        $this->write($this->document([$this->entry(self::ENDPOINT, 'tok', -60, 'payments-service')]));

        $this->expectException(NexusDeveloperCredentialsException::class);
        $this->expectExceptionMessage('westyx dev setup --service=payments-service');
        $this->creds()->credentialFor(self::ENDPOINT, time());
    }

    /**
     * The client refreshes 60 s ahead of expiry. An entry inside that window
     * would be installed, seen as expiring on the very next request, and re-read
     * from disk every time - with no message to the developer until it truly
     * expired.
     */
    public function testAnEntryExpiringInsideTheRefreshWindowIsRefused(): void
    {
        $now = time();
        $this->write($this->document([$this->entry(self::ENDPOINT, 'tok', 30)]));

        $this->expectException(NexusDeveloperCredentialsException::class);
        $this->creds()->credentialFor(self::ENDPOINT, $now + 60);
    }

    public function testAnEntryOutlivingTheRefreshWindowIsAccepted(): void
    {
        $now = time();
        $this->write($this->document([$this->entry(self::ENDPOINT, 'tok', 120)]));

        self::assertSame('tok', $this->creds()->credentialFor(self::ENDPOINT, $now + 60)->token());
    }

    /** Availability is presence; validity is resolution's question. */
    public function testAnExpiredEntryIsStillAvailable(): void
    {
        $this->write($this->document([$this->entry(self::ENDPOINT, 'tok', -3600)]));
        self::assertTrue($this->creds()->hasCredentialFor(self::ENDPOINT));
    }

    // ── malformed input ───────────────────────────────────────────────────────

    public function testAFutureFileVersionIsRefused(): void
    {
        $this->write($this->document([$this->entry(self::ENDPOINT, 'tok', 3600)], version: 2));

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('is not version 1');
        $this->creds()->credentialFor(self::ENDPOINT, time());
    }

    public function testMalformedJsonIsReportedWithoutEchoingTheFile(): void
    {
        $this->write('{"version":1,"credentials":[');

        try {
            $this->creds()->credentialFor(self::ENDPOINT, time());
            self::fail('expected a parse failure');
        } catch (NexusException $e) {
            self::assertStringContainsString('could not be parsed', $e->getMessage());
            self::assertStringNotContainsString('credentials', substr($e->getMessage(), 40));
        }
    }

    public function testUnknownKeysAreIgnoredSoANewerCliStaysCompatible(): void
    {
        $entry = $this->entry(self::ENDPOINT, 'tok', 3600);
        $entry['region'] = 'eu-central-1';
        $this->write(json_encode([
            'version' => 1,
            'generator' => 'westyx-cli/9.9.9',
            'credentials' => [$entry],
        ], JSON_THROW_ON_ERROR));

        self::assertSame('tok', $this->creds()->credentialFor(self::ENDPOINT, time())->token());
    }

    public function testAMissingFileIsSimplyNoCredentials(): void
    {
        self::assertFalse($this->creds()->hasCredentialFor(self::ENDPOINT));
    }

    public function testAnEntryWithAnEmptyTokenIsSkipped(): void
    {
        $this->write($this->document([$this->entry(self::ENDPOINT, '', 3600)]));
        self::assertFalse($this->creds()->hasCredentialFor(self::ENDPOINT));
    }

    // ── WESTYX_DEV_TOKEN ──────────────────────────────────────────────────────

    public function testTheEnvironmentTokenOverridesTheFile(): void
    {
        $this->write($this->document([$this->entry(self::ENDPOINT, 'from-file', 3600)]));
        putenv('WESTYX_DEV_TOKEN=from-env');

        self::assertSame('from-env', $this->creds()->credentialFor(self::ENDPOINT, time())->token());
    }

    public function testTheEnvironmentTokenWorksWithNoFileAtAll(): void
    {
        putenv('WESTYX_DEV_TOKEN=from-env');
        self::assertTrue($this->creds()->hasCredentialFor(self::ENDPOINT));
        self::assertSame('from-env', $this->creds()->credentialFor(self::ENDPOINT, time())->token());
    }

    public function testAnEnvironmentJwtExpiringInsideTheRefreshWindowIsRefused(): void
    {
        $now = time();
        $payload = rtrim(strtr(base64_encode((string) json_encode(['exp' => $now + 30])), '+/', '-_'), '=');
        putenv("WESTYX_DEV_TOKEN=header.{$payload}.signature");

        $this->expectException(NexusDeveloperCredentialsException::class);
        $this->expectExceptionMessage('WESTYX_DEV_TOKEN');
        $this->creds()->credentialFor(self::ENDPOINT, $now + 60);
    }

    public function testAnEnvironmentTokenThatIsNotAJwtGetsANominalLifetime(): void
    {
        putenv('WESTYX_DEV_TOKEN=an-opaque-session-token');
        $expiry = $this->creds()->credentialFor(self::ENDPOINT, 1_000)->expiresAt();

        self::assertNotNull($expiry);
        self::assertGreaterThan(1_000, $expiry);
    }

    // ── the config directory, Go's rules ──────────────────────────────────────

    public function testTheDefaultDirectoryFollowsXdgWhenItIsAbsolute(): void
    {
        if (PHP_OS_FAMILY === 'Windows' || PHP_OS_FAMILY === 'Darwin') {
            self::markTestSkipped('XDG rules apply to the unix branch');
        }
        $home = getenv('HOME');
        $xdg = getenv('XDG_CONFIG_HOME');

        try {
            putenv('HOME=/home/dev');
            putenv('XDG_CONFIG_HOME=/xdg');
            self::assertSame('/xdg' . DIRECTORY_SEPARATOR . 'westyx', DevCredentials::defaultDir());

            // Go refuses a relative XDG_CONFIG_HOME and falls back to $HOME.
            putenv('XDG_CONFIG_HOME=relative/config');
            self::assertSame(
                '/home/dev/.config' . DIRECTORY_SEPARATOR . 'westyx',
                DevCredentials::defaultDir(),
            );
        } finally {
            putenv(is_string($home) ? "HOME={$home}" : 'HOME');
            putenv(is_string($xdg) ? "XDG_CONFIG_HOME={$xdg}" : 'XDG_CONFIG_HOME');
        }
    }
}
