<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\SecretFileStore;
use WestyxNexus\Tests\Support\ClientTestCase;

/**
 * How file-type secrets reach the filesystem.
 *
 * A secret written to disk is only as protected as the file it lands in, so
 * each guarantee is asserted directly rather than inferred from the code:
 * the mode, the directory, the refusal to write through a planted symlink,
 * the isolation between clients, and the cleanup.
 */
class SecretFileStoreTest extends ClientTestCase
{
    private const KEY_MATERIAL = '-----BEGIN ' . "PRIVATE KEY-----\nMIIEvQ\n-----END " . "PRIVATE KEY-----\n";

    private function fileSecretBody(string $key = 'TLS_KEY', string $value = self::KEY_MATERIAL): string
    {
        return $this->syncBody([
            'configs' => [],
            'flags' => [],
            'secrets' => [$key => ['value' => $value, 'version' => 1, 'type' => 'file']],
        ]);
    }

    private function clientWithFileSecret(string $key = 'TLS_KEY', string $value = self::KEY_MATERIAL): NexusClient
    {
        return NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 300),
            $this->mockHttp([$this->jsonResponse(200, $this->fileSecretBody($key, $value))]),
        );
    }

    public function testTheSecretIsWrittenAndReadableThroughThePath(): void
    {
        $client = $this->clientWithFileSecret();
        $path = $client->getSecretFilePath('TLS_KEY');

        $this->assertNotNull($path);
        $this->assertFileExists($path);
        $this->assertSame(self::KEY_MATERIAL, file_get_contents($path));
    }

    public function testTheFileIsCreatedPrivateToTheOwner(): void
    {
        $client = $this->clientWithFileSecret();
        $path = (string) $client->getSecretFilePath('TLS_KEY');

        clearstatcache(true, $path);
        $this->assertSame(0o600, fileperms($path) & 0o777, 'a file-type secret must not be readable by anyone else');
    }

    public function testTheContainingDirectoryIsPrivateToTheOwner(): void
    {
        $client = $this->clientWithFileSecret();
        $directory = dirname((string) $client->getSecretFilePath('TLS_KEY'));

        clearstatcache(true, $directory);
        $this->assertSame(0o700, fileperms($directory) & 0o777);
        $this->assertNotSame(
            rtrim(sys_get_temp_dir(), '/'),
            $directory,
            'secrets must live in a directory of their own, not directly in the shared temp dir',
        );
    }

    /**
     * The path is handed to the application and ends up in configuration files,
     * environment variables and process listings, so neither the key name nor
     * anything derived from the value may be recoverable from it.
     */
    public function testThePathLeaksNeitherTheKeyNameNorTheValue(): void
    {
        $client = $this->clientWithFileSecret('DATABASE_TLS_CLIENT_KEY');
        $path = (string) $client->getSecretFilePath('DATABASE_TLS_CLIENT_KEY');

        $this->assertStringNotContainsString('DATABASE_TLS_CLIENT_KEY', $path);
        $this->assertStringNotContainsString(substr(hash('sha256', self::KEY_MATERIAL), 0, 16), $path);
    }

    /**
     * Two clients holding the same secret must not resolve to one file. They
     * did when the name was derived from the key and the value: whichever
     * client was destroyed first unlinked the file out from under the other,
     * and PHP-FPM runs many workers with exactly the same secrets.
     */
    public function testTwoClientsGetIndependentFiles(): void
    {
        $first = $this->clientWithFileSecret();
        $second = $this->clientWithFileSecret();

        $firstPath = (string) $first->getSecretFilePath('TLS_KEY');
        $secondPath = (string) $second->getSecretFilePath('TLS_KEY');

        $this->assertNotSame($firstPath, $secondPath);

        unset($first);
        $this->assertFileDoesNotExist($firstPath);
        $this->assertFileExists($secondPath, "one client's cleanup must not remove another client's secret");
        $this->assertSame(self::KEY_MATERIAL, file_get_contents($secondPath));
    }

    /**
     * A file created with O_EXCL cannot be redirected by a symlink planted at
     * the target path, so a secret can never be written into a file somebody
     * else owns.
     */
    public function testAPlantedSymlinkIsNotFollowed(): void
    {
        $store = new SecretFileStore();
        $store->sync(['TLS_KEY' => ['value' => 'first-write', 'type' => 'file']]);
        $path = (string) $store->path('TLS_KEY');

        $attackerTarget = sys_get_temp_dir() . '/nexus-symlink-probe-' . bin2hex(random_bytes(6));
        touch($attackerTarget);

        unlink($path);
        symlink($attackerTarget, $path);

        // A second sync must replace the symlink rather than write through it.
        $store->sync(['TLS_KEY' => ['value' => self::KEY_MATERIAL, 'type' => 'file']]);

        $this->assertFalse(is_link($path), 'the symlink must have been replaced by a real file');
        $this->assertSame('', file_get_contents($attackerTarget), 'nothing may be written through the symlink');
        $this->assertSame(self::KEY_MATERIAL, file_get_contents($path));
        $this->assertSame(0o600, fileperms($path) & 0o777);

        unlink($attackerTarget);
        $store->cleanup();
    }

    public function testAKeyThatDisappearsFromTheSnapshotHasItsFileRemoved(): void
    {
        $store = new SecretFileStore();
        $store->sync(['TLS_KEY' => ['value' => self::KEY_MATERIAL, 'type' => 'file']]);
        $path = (string) $store->path('TLS_KEY');
        $this->assertFileExists($path);

        $store->sync([]);

        $this->assertNull($store->path('TLS_KEY'));
        $this->assertFileDoesNotExist($path);
        $store->cleanup();
    }

    public function testCleanupRemovesTheFilesAndTheDirectory(): void
    {
        $store = new SecretFileStore();
        $store->sync(['TLS_KEY' => ['value' => self::KEY_MATERIAL, 'type' => 'file']]);
        $path = (string) $store->path('TLS_KEY');
        $directory = dirname($path);

        $store->cleanup();

        $this->assertFileDoesNotExist($path);
        $this->assertDirectoryDoesNotExist($directory);
    }

    public function testCleanupIsIdempotent(): void
    {
        $store = new SecretFileStore();
        $store->sync(['TLS_KEY' => ['value' => self::KEY_MATERIAL, 'type' => 'file']]);
        $store->cleanup();
        $store->cleanup();

        $this->assertNull($store->path('TLS_KEY'));
    }

    /**
     * A client that never receives a file-type secret must leave nothing on
     * disk at all - including when its construction fails.
     */
    public function testNoDirectoryIsCreatedWithoutAFileTypeSecret(): void
    {
        $store = new SecretFileStore();
        $store->sync(['db_pass' => ['value' => 'hunter2', 'type' => 'text']]);

        $this->assertNull($store->path('db_pass'));
        $ref = new \ReflectionProperty(SecretFileStore::class, 'directory');
        $this->assertNull($ref->getValue($store), 'no temp directory may be created for text-only secrets');
    }

    /**
     * A destructor runs on partially-constructed objects too: a constructor
     * that threw, or - as every consumer's test suite does - a mock built
     * without invoking the constructor at all. Reaching for an uninitialised
     * field there turns into an error at an arbitrary later point, during
     * garbage collection.
     */
    public function testTheDestructorToleratesAPartiallyConstructedClient(): void
    {
        $client = (new \ReflectionClass(NexusClient::class))->newInstanceWithoutConstructor();

        unset($client);

        $this->expectNotToPerformAssertions();
    }

    public function testTextTypeSecretsAreNotMaterialised(): void
    {
        $client = $this->skClient();
        $this->assertNull($client->getSecretFilePath('db_pass'));
        $this->assertSame('hunter2', $client->getSecret('db_pass'));
    }

    public function testGetSecretReturnsNullForAFileTypeSecret(): void
    {
        $client = $this->clientWithFileSecret();
        $this->assertNull($client->getSecret('TLS_KEY'));
    }

    /**
     * getSecretFilePath() reads through the cache like every other accessor, so
     * a snapshot past its TTL is refreshed here too and the path stops being
     * handed out once the server drops the secret.
     */
    public function testAnExpiredSnapshotIsRefreshedBeforeThePathIsReturned(): void
    {
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 0),
            $this->mockHttp([
                $this->jsonResponse(200, $this->fileSecretBody()),
                $this->jsonResponse(200, $this->syncBody(['configs' => [], 'flags' => [], 'secrets' => []])),
            ]),
        );

        $this->assertNull($client->getSecretFilePath('TLS_KEY'));
    }
}
