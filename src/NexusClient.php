<?php

declare(strict_types=1);

namespace WestyxNexus;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use WestyxNexus\Exceptions\NexusAbAddonNotAvailableException;
use WestyxNexus\Exceptions\NexusApiException;
use WestyxNexus\Exceptions\NexusBillingException;
use WestyxNexus\Exceptions\NexusEnvironmentDisabledException;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Exceptions\NexusNotFoundException;
use WestyxNexus\Exceptions\NexusPublicKeyException;
use WestyxNexus\Exceptions\NexusQuarantinedException;
use WestyxNexus\Exceptions\NexusRateLimitedException;
use WestyxNexus\Exceptions\NexusServiceKindMismatchException;
use WestyxNexus\Exceptions\NexusServiceLockedException;
use WestyxNexus\Exceptions\NexusSessionExpiredException;
use WestyxNexus\Exceptions\NexusTenantDeletedException;
use WestyxNexus\Exceptions\NexusTokenSourceException;
use WestyxNexus\Exceptions\NexusUnauthorizedException;
use WestyxNexus\Http\BodyReader;
use WestyxNexus\Http\CaBundleBuilder;
use WestyxNexus\Http\CurlSseTransport;
use WestyxNexus\Http\ResponseMapper;
use WestyxNexus\Http\SseTransport;
use WestyxNexus\Http\Transport;
use WestyxNexus\Support\AttributeValidator;
use WestyxNexus\Support\Json;
use WestyxNexus\Support\SafeLog;
use WestyxNexus\Support\SdkVersion;

class NexusClient
{
    /** Cap on a /v1/sync payload. Large, but a snapshot never approaches it. */
    private const SYNC_BODY_LIMIT = 10_485_760;

    /** Cap on the small JSON bodies of every other endpoint. */
    private const SMALL_BODY_LIMIT = 1_048_576;

    /** Content-Type for the JSON write and exchange bodies. */
    private const CONTENT_TYPE_JSON = 'application/json';

    /**
     * Pre-emptive refresh window (seconds). A session within this window of
     * expiry is refreshed before the next request rather than being used stale.
     */
    private const SESSION_REFRESH_WINDOW = 60;

    /** Maximum accepted WIF session TTL (7 days). */
    private const MAX_SESSION_TTL = 604_800;

    /** Lifetime assumed for an adopted session whose source could not state one. */
    private const SESSION_ADOPTED_DEFAULT_TTL = 300;

    /** Default SSE reconnect schedule, in seconds. */
    private const DEFAULT_POLLING_SCHEDULE = [5 * 60, 10 * 60, 20 * 60, 40 * 60, 60 * 60];

    /** Seconds between attempts while the environment is switched off. */
    private const ENVIRONMENT_HOLD_SECONDS = 300;

    /** Safe upper bound on quarantine sleep waits (1 hour). */
    private const MAX_QUARANTINE_DELAY_SECONDS = 3600;

    /** Brief hold after a transient refresh failure so expired-TTL reads do not hammer /v1/sync. */
    private const TRANSIENT_REFRESH_HOLD_SECONDS = 5;

    /** A stream connection that stayed up this long restarts the error budget; a shorter one counts as a failure. */
    private const STREAM_STABLE_SECONDS = 30;

    /** Names listed per kind in the startup summary before it says how many more. */
    private const STARTUP_NAMES_LIMIT = 50;

    /** Set to `1` on a client created without a logger, writes the startup summary to stderr. */
    public const LOG_STARTUP_ENV = 'WESTYX_NEXUS_LOG_STARTUP';

    /**
     * Where the startup line goes without a logger; replaced in tests via reflection.
     *
     * @var (\Closure(string): void)|null
     */
    private static ?\Closure $startupSink = null;

    private readonly Cache $cache;

    private ?SecretFileStore $secretFiles = null;

    private bool $closed = false;

    /**
     * Resolved once at construction; see NexusConfig::$sseReconnectCooldown.
     *
     * @var non-empty-list<int> seconds to keep polling before each stream retry
     */
    private readonly array $pollingSchedule;

    private string $keyType = 'sk';

    private string $serviceKind = '';

    private int $snapshotGeneration = 0;

    // WIF session state
    /** @var \WeakMap<self, string> the WIF session token; not a property, so var_export finds nothing */
    private static \WeakMap $sessionTokens;

    private ?int $sessionExpiresAt = null; // Unix timestamp

    /** Unix timestamp when pre-emptive refresh begins (prevents refresh storms on short TTLs without extending expiry). */
    private ?int $sessionRefreshAt = null;

    /** Monotonic timestamp until which no background sync is attempted, set by a switched-off environment. */
    private ?float $environmentHeldUntil = null;

    private bool $environmentDisabledReported = false;

    /** Monotonic timestamp until which expired-TTL reads serve cache after a transient/429 refresh failure. */
    private ?float $refreshHeldUntil = null;

    private bool $serviceLocked = false;

    /** @var list<SyncError> */
    private array $syncErrors = [];

    /** Monotonic timestamp when the current stream connection delivered its first line, or null before that. */
    private ?float $streamConnectedAt = null;

    private ?AwsIamExchange $awsIamExchange = null;

    /** Detection is stable for a client's lifetime; the credential is not. */
    private ?WifProvider $resolvedProvider = null;

    private ?WifContext $wifContext = null;

    /**
     * Wall-clock source for WIF session-expiry and quarantine timestamps.
     *
     * @var \Closure(): int
     */
    private \Closure $clock;

    /** Reference to the default wall-clock closure so monotonicNow() detects test overrides of $clock. */
    private readonly \Closure $defaultClock;

    /**
     * Sleep function, so the reconnect and polling schedules can be exercised
     * without a test taking minutes. Overridden via reflection.
     *
     * @var \Closure(int): void
     */
    private \Closure $sleeper;

    private function __construct(
        private readonly NexusConfig $config,
        private readonly Transport $transport,
        private readonly SseTransport $sseTransport,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
    ) {
        $this->cache = new Cache($config->ttl);
        $this->keyType = $this->detectKeyType($config->apiKey(), $config->wif !== null);
        $this->defaultClock = static fn (): int => time();
        $this->clock = $this->defaultClock;
        $this->sleeper = static function (int $seconds): void {
            sleep($seconds);
        };

        NexusConfig::assertValidReconnectCooldown($config->sseReconnectCooldown);
        $this->pollingSchedule = self::resolvePollingSchedule($config->sseReconnectCooldown);

        if ($config->wif !== null
            && $config->wif->credentialSource === null
            && $config->wif->provider === WifProvider::AWS_IAM
        ) {
            $this->awsIamExchange = AwsIamExchange::create(
                $config->wif,
                AwsIamExchange::serverIdFromBaseUrl($config->baseUrl),
                $requestFactory,
                $streamFactory,
            );
        }
    }

    /**
     * Create a client: performs the WIF session exchange (if configured) and
     * then the initial sync. Throws on failure - a client whose create() failed
     * must not be used.
     */
    public static function create(
        NexusConfig $config,
        ?ClientInterface $http = null,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
        ?SseTransport $sseTransport = null,
    ): self {
        if ($config->apiKey() === '' && $config->wif === null) {
            throw new \InvalidArgumentException('nexus: apiKey or wif must be configured');
        }

        $proxyUrl = $config->proxyUrl();
        $caCertFile = $config->caCertFile;
        $hasClosedNetworkOverrides = $proxyUrl !== null || $caCertFile !== null;

        if ($hasClosedNetworkOverrides && ($http !== null || $sseTransport !== null)) {
            throw new \InvalidArgumentException(
                'nexus: cannot inject a custom HTTP client or SseTransport when closed-network proxy or caCertFile is active',
            );
        }

        $mergedCaFile = $caCertFile !== null ? CaBundleBuilder::buildMergedBundle($caCertFile) : null;

        $transport = Transport::discover(
            $config->baseUrl,
            $http,
            $requestFactory,
            $streamFactory,
            $proxyUrl,
            $mergedCaFile,
        );
        $client = new self(
            $config,
            $transport,
            $sseTransport ?? new CurlSseTransport($proxyUrl, $mergedCaFile),
            $requestFactory,
            $streamFactory,
        );

        if ($config->wif !== null) {
            $client->refreshSession();
        }
        $client->sync();
        $client->logStartupSummary();

        return $client;
    }

    /**
     * Deterministically cleans up materialised file secrets and clears any held WIF session token.
     * Idempotent; safe to call multiple times in long-running runtimes (Swoole, RoadRunner, Octane).
     */
    public function close(): void
    {
        if ($this->closed) {
            return;
        }
        $this->closed = true;
        $this->secretFiles?->cleanup();
        $this->secretFiles = null;
        $this->clearSessionToken();
    }

    private function isClosed(): bool
    {
        return $this->closed;
    }

    private function requireOpen(): void
    {
        if ($this->closed) {
            throw new NexusException('nexus: client is closed');
        }
    }

    public function __destruct()
    {
        $this->close();
    }

    public function __clone(): void
    {
        throw new \LogicException('nexus: NexusClient cannot be cloned');
    }

    /** The file-secret store, created on first use. */
    private function secretFiles(): SecretFileStore
    {
        return $this->secretFiles ??= new SecretFileStore();
    }

    // ── Sync ─────────────────────────────────────────────────────────────────

    /** @throws NexusException when the sync fails; a refusal is a NexusApiException or one of its narrower siblings */
    public function sync(): void
    {
        $this->requireOpen();
        $headers = $this->applyAuth();
        $etag = $this->cache->getEtag();
        if ($etag !== null) {
            $headers['If-None-Match'] = $etag;
        }

        $response = $this->transport->send('GET', '/v1/sync', $headers, null, 'sync');
        $status = $response->getStatusCode();

        if ($status === 304) {
            $this->cache->touch();
            $this->clearEnvironmentHold();
            $this->refreshHeldUntil = null;
            $this->logDebug('nexus: sync not modified', ['ttl_seconds' => $this->config->ttl]);

            return;
        }

        $error = ResponseMapper::toException($response, 'sync', [200]);
        if ($error instanceof NexusUnauthorizedException) {
            $this->clearSessionToken();
        } elseif ($error instanceof NexusEnvironmentDisabledException) {
            $this->holdForDisabledEnvironment($error);
        } elseif ($error instanceof NexusServiceLockedException) {
            $this->holdForLockedService($error);
        }
        if ($error !== null) {
            throw $error;
        }

        $body = Json::decodeArray(
            BodyReader::read($response->getBody(), self::SYNC_BODY_LIMIT, 'sync'),
            'sync',
        );

        // Materialise file-type secrets BEFORE committing cache & ETag so a disk
        // failure does not leave the cache ahead of the filesystem.
        $secrets = is_array($body['secrets'] ?? null) ? $body['secrets'] : [];
        $this->secretFiles()->sync($secrets);

        $this->keyType = is_string($body['key_type'] ?? null) ? $body['key_type'] : $this->keyType;
        if (is_string($body['service_kind'] ?? null) && $body['service_kind'] !== '') {
            $this->serviceKind = $body['service_kind'];
        }
        $this->cache->set($body);
        ++$this->snapshotGeneration;

        $newEtag = $response->getHeaderLine('ETag');
        $this->cache->setEtag($newEtag !== '' ? $newEtag : null);

        $this->clearEnvironmentHold();
        $this->refreshHeldUntil = null;
        $this->recordSyncErrors(SyncError::parseAll($body));

        $this->logDebug('nexus: sync completed', [
            'configs' => is_array($body['configs'] ?? null) ? count($body['configs']) : 0,
            'secrets' => count($secrets),
            'flags' => is_array($body['flags'] ?? null) ? count($body['flags']) : 0,
            'key_type' => $this->keyType,
        ]);
    }

    /**
     * Monotonically increasing counter incremented on each 200 sync snapshot.
     * Used by the OpenFeature provider to invalidate targeting memo & holds.
     */
    public function snapshotGeneration(): int
    {
        return $this->snapshotGeneration;
    }

    // ── Read methods ──────────────────────────────────────────────────────────

    /** Returns the config value as delivered in JSON, or $default if absent. */
    public function getConfig(string $key, mixed $default = null): mixed
    {
        $data = $this->cacheOrSync();
        $configs = $data['configs'] ?? null;
        $entry = is_array($configs) ? ($configs[$key] ?? null) : null;
        if (!is_array($entry) || !array_key_exists('value', $entry)) {
            return $default;
        }

        return $entry['value'];
    }

    /**
     * Returns all configs as key => value.
     *
     * @return array<string, mixed>
     */
    public function getAllConfigs(): array
    {
        $data = $this->cacheOrSync();
        $result = [];
        foreach (is_array($data['configs'] ?? null) ? $data['configs'] : [] as $key => $entry) {
            if (!is_array($entry) || !array_key_exists('value', $entry)) {
                continue;
            }
            $result[(string) $key] = $entry['value'];
        }

        return $result;
    }

    /**
     * Returns the plaintext value of a text-type secret.
     *
     * @throws NexusPublicKeyException           for public keys
     * @throws NexusServiceKindMismatchException for frontend services
     */
    public function getSecret(string $key): ?string
    {
        $this->assertSecretKey();
        $data = $this->cacheOrSync();
        $secrets = $data['secrets'] ?? null;
        $entry = is_array($secrets) ? ($secrets[$key] ?? null) : null;
        if (!is_array($entry)) {
            return null;
        }
        // File-type secrets are read through getSecretFilePath().
        if (($entry['type'] ?? 'text') === 'file') {
            return null;
        }

        return is_string($entry['value'] ?? null) ? $entry['value'] : null;
    }

    /**
     * Returns the filesystem path of a file-type secret, or null when there is
     * none. The file lives in a private directory owned by this client.
     *
     * @throws NexusPublicKeyException           for public keys
     * @throws NexusServiceKindMismatchException for frontend services
     */
    public function getSecretFilePath(string $key): ?string
    {
        $this->requireOpen();
        $this->assertSecretKey();
        $this->cacheOrSync();

        return $this->secretFiles?->path($key);
    }

    /**
     * Returns the flag's is_active state, or null when the flag is not defined.
     */
    public function findFlag(string $key): ?bool
    {
        $data = $this->cacheOrSync();
        $flags = $data['flags'] ?? null;
        $entry = is_array($flags) ? ($flags[$key] ?? null) : null;
        if (!is_array($entry) || !is_bool($entry['is_active'] ?? null)) {
            return null;
        }

        return $entry['is_active'];
    }

    /** Returns the flag's is_active state, or $default if absent. */
    public function getFlag(string $key, bool $default = false): bool
    {
        return $this->findFlag($key) ?? $default;
    }

    /**
     * Returns all flags as key => bool.
     *
     * @return array<string, bool>
     */
    public function getAllFlags(): array
    {
        $data = $this->cacheOrSync();
        $result = [];
        foreach (is_array($data['flags'] ?? null) ? $data['flags'] : [] as $key => $entry) {
            if (!is_array($entry) || !is_bool($entry['is_active'] ?? null)) {
                continue;
            }
            $result[(string) $key] = $entry['is_active'];
        }

        return $result;
    }

    /** `sk`, `pk` or `wif`: what the last sync reported, before it the `apiKey` prefix or WIF mode. */
    public function getKeyType(): string
    {
        return $this->keyType;
    }

    /**
     * What the last sync reported it did not deliver - empty when everything arrived.
     *
     * @return list<SyncError>
     */
    public function syncErrors(): array
    {
        return $this->syncErrors;
    }

    // ── Write methods ─────────────────────────────────────────────────────────

    /**
     * Creates or updates a secret (POST /v1/secrets). Secret key only.
     *
     * @throws NexusPublicKeyException           immediately for public keys (no HTTP call)
     * @throws NexusServiceKindMismatchException immediately for frontend services
     * @throws NexusApiException                 when the API refuses the write
     */
    public function setSecret(string $key, #[\SensitiveParameter] string $value, string $type = 'text'): void
    {
        $this->requireOpen();
        $this->assertSecretKey();

        $response = $this->transport->send(
            'POST',
            '/v1/secrets',
            $this->applyAuth() + ['Content-Type' => self::CONTENT_TYPE_JSON],
            Json::encode(['key' => $key, 'value' => $value, 'type' => $type], 'setSecret'),
            'setSecret',
        );

        $error = ResponseMapper::toException($response, 'setSecret', [200, 201]);
        if ($error instanceof NexusUnauthorizedException) {
            $this->clearSessionToken();
        }
        if ($error !== null) {
            throw $error;
        }
    }

    /**
     * Deletes all versions of a secret (DELETE /v1/secrets/:key). Secret key only.
     */
    public function deleteSecret(string $key): void
    {
        $this->requireOpen();
        $this->assertSecretKey();

        $response = $this->transport->send(
            'DELETE',
            '/v1/secrets/' . rawurlencode($key),
            $this->applyAuth(),
            null,
            'deleteSecret',
        );

        $error = ResponseMapper::toException($response, 'deleteSecret', [200, 204]);
        if ($error instanceof NexusUnauthorizedException) {
            $this->clearSessionToken();
        }
        if ($error !== null) {
            throw $error;
        }
    }

    /**
     * Deletes one version of a secret (DELETE /v1/secrets/:key?version=N).
     * Secret key only.
     */
    public function deleteSecretVersion(string $key, int $version): void
    {
        $this->requireOpen();
        $this->assertSecretKey();

        $response = $this->transport->send(
            'DELETE',
            '/v1/secrets/' . rawurlencode($key) . '?version=' . $version,
            $this->applyAuth(),
            null,
            'deleteSecretVersion',
        );

        $error = ResponseMapper::toException($response, 'deleteSecretVersion', [200, 204]);
        if ($error instanceof NexusUnauthorizedException) {
            $this->clearSessionToken();
        }
        if ($error !== null) {
            throw $error;
        }
    }

    // ── A/B testing ───────────────────────────────────────────────────────────

    /**
     * Batch-evaluates AB Testing flags for one user (POST /v1/flags/evaluate-ab).
     *
     * @param string[]             $keys
     * @param array<string, mixed> $attributes
     *
     * @return array<string, bool>
     *
     * @throws NexusAbAddonNotAvailableException if the add-on is not active (403)
     * @throws NexusApiException                 any other refusal, e.g. NexusEnvironmentDisabledException
     * @throws \InvalidArgumentException         if an attribute value is not a string
     */
    public function evaluateAb(array $keys, string $userId, array $attributes = []): array
    {
        $this->requireOpen();
        $validated = AttributeValidator::validated($attributes, 'evaluateAb');

        $payload = [
            'keys' => array_values($keys),
            'user_id' => $userId,
            // Empty attributes must encode as JSON object {}, never JSON array [].
            'attributes' => $validated === [] ? new \stdClass() : $validated,
        ];

        $response = $this->transport->send(
            'POST',
            '/v1/flags/evaluate-ab',
            $this->applyAuth() + ['Content-Type' => self::CONTENT_TYPE_JSON],
            Json::encode($payload, 'evaluateAb'),
            'evaluateAb',
        );

        $error = ResponseMapper::toException($response, 'evaluateAb', [200]);
        if ($error instanceof NexusUnauthorizedException) {
            $this->clearSessionToken();
        } elseif ($error instanceof NexusEnvironmentDisabledException) {
            $this->holdForDisabledEnvironment($error);
        } elseif ($error instanceof NexusServiceLockedException) {
            $this->holdForLockedService($error);
        }
        if ($error !== null) {
            throw $error;
        }

        $body = Json::decodeArray(
            BodyReader::read($response->getBody(), self::SMALL_BODY_LIMIT, 'evaluateAb'),
            'evaluateAb',
        );
        $results = is_array($body['results'] ?? null) ? $body['results'] : [];

        $out = [];
        foreach ($results as $flag => $active) {
            if (!is_bool($active)) {
                continue;
            }
            $out[(string) $flag] = $active;
        }

        return $out;
    }

    // ── SSE streaming ─────────────────────────────────────────────────────────

    /**
     * Follow the live-update stream. Blocking, and it does not return.
     *
     * @param int $maxErrors consecutive transport errors before falling back to polling (must be >= 1)
     *
     * @throws \InvalidArgumentException      if $maxErrors < 1
     * @throws NexusException                 if no streaming-capable transport is available
     * @throws NexusUnauthorizedException     if the credentials are rejected
     * @throws NexusBillingException          if the account is suspended
     * @throws NexusNotFoundException         if the service/slug is not found
     * @throws NexusTenantDeletedException    if the tenant has been deleted (410)
     * @throws NexusServiceLockedException    if the service is locked (423)
     * @throws NexusSessionExpiredException   if the WIF session expired and cannot be renewed
     * @throws NexusTokenSourceException      if the configured WIF credential source failed
     */
    public function connectStream(int $maxErrors = 3): void
    {
        $this->requireOpen();
        if ($maxErrors < 1) {
            throw new \InvalidArgumentException("nexus: maxErrors must be at least 1 (got {$maxErrors})");
        }

        if (!$this->sseTransport->isAvailable()) {
            throw new NexusException(
                'nexus: live updates need a streaming-capable transport, but '
                . $this->sseTransport->unavailableReason() . '. TTL polling works without it - '
                . 'read configs and flags normally and they refresh on the configured ttl.',
            );
        }

        $pollingAttempts = 0;

        while (!$this->isClosed()) {
            $errors = 0;
            $backoff = 1;

            while ($errors < $maxErrors && !$this->isClosed()) {
                $this->streamConnectedAt = null;
                $failure = null;

                try {
                    $this->runStreamOnce();
                } catch (
                    NexusUnauthorizedException
                    |NexusBillingException
                    |NexusNotFoundException
                    |NexusTenantDeletedException
                    |NexusSessionExpiredException
                    |NexusTokenSourceException $e
                ) {
                    throw $e;
                } catch (NexusServiceLockedException $e) {
                    $this->holdForLockedService($e);

                    throw $e;
                } catch (NexusQuarantinedException $e) {
                    if (!$this->isClosed()) {
                        $this->sleep($this->quarantineDelay($e->expiresAt));
                    }

                    continue;
                } catch (NexusEnvironmentDisabledException $e) {
                    if (!$this->isClosed()) {
                        $this->holdForDisabledEnvironment($e);
                        $this->sleep(self::ENVIRONMENT_HOLD_SECONDS);
                    }

                    continue;
                } catch (\Exception $e) {
                    $failure = $e;
                }

                if ($this->isClosed()) {
                    break;
                }

                if ($this->streamStayedUp()) {
                    $errors = 0;
                    $backoff = 1;
                    $pollingAttempts = 0;
                    $this->logDebug('nexus: SSE stream ended, reconnecting', [
                        'error' => $failure?->getMessage(),
                    ]);
                    // Small randomized jitter prevents thundering-herd reconnects on pod restarts.
                    $this->sleep(random_int(1, 3));

                    continue;
                }

                $errors++;
                $this->logError('nexus: SSE transport error', [
                    'attempt' => $errors,
                    'max_errors' => $maxErrors,
                    'error' => $failure?->getMessage()
                        ?? 'the stream ended within ' . self::STREAM_STABLE_SECONDS . 's of connecting',
                ]);
                if ($errors < $maxErrors) {
                    $delay = $backoff;
                    if ($failure instanceof NexusRateLimitedException && $failure->retryAfterSeconds !== null) {
                        $delay = min(max($backoff, $failure->retryAfterSeconds), self::MAX_QUARANTINE_DELAY_SECONDS);
                    }
                    $this->logInfo('nexus: SSE reconnecting', [
                        'attempt' => $errors,
                        'backoff_seconds' => $delay,
                    ]);
                    $this->sleep($delay);
                    $backoff = min($backoff * 2, 30);
                }
            }

            if (!$this->isClosed()) {
                $window = self::pollingScheduleAt($this->pollingSchedule, $pollingAttempts++);
                $this->logError('nexus: SSE max errors reached, falling back to TTL polling', [
                    'cooldown_seconds' => $window,
                ]);
                $this->pollDuring($window);
            }
        }
    }

    private function runStreamOnce(): void
    {
        $eventType = '';
        $sawData = false;

        $response = $this->sseTransport->stream(
            $this->transport->baseUrl() . '/v1/stream',
            $this->applyAuth() + ['X-Nexus-SDK' => SdkVersion::headerValue()],
            $this->config->sseConnectTimeout,
            $this->config->sseIdleTimeout,
            function (string $line) use (&$eventType, &$sawData): void {
                $this->streamConnectedAt ??= $this->monotonicNow();
                if ($line === '') {
                    if ($sawData) {
                        $this->handleStreamEvent($eventType);
                    }
                    $eventType = '';
                    $sawData = false;

                    return;
                }
                if (str_starts_with($line, 'event:')) {
                    // Per WHATWG EventSource, strip at most one leading space after ':'.
                    $val = substr($line, 6);
                    if (str_starts_with($val, ' ')) {
                        $val = substr($val, 1);
                    }
                    $eventType = $val;

                    return;
                }
                if (str_starts_with($line, 'data:')) {
                    $sawData = true;
                }
            },
        );

        if ($response->status !== 200) {
            $error = ResponseMapper::forStatus($response->status, $response->errorBody, 'stream');
            if ($error instanceof NexusUnauthorizedException) {
                $this->clearSessionToken();
            }

            throw $error;
        }

        $this->logDebug('nexus: SSE stream ended', []);
    }

    /** Whether the connection just ended stayed up long enough to count as established. */
    private function streamStayedUp(): bool
    {
        return $this->streamConnectedAt !== null
            && ($this->monotonicNow() - $this->streamConnectedAt) >= self::STREAM_STABLE_SECONDS;
    }

    private function pollDuring(int $seconds): void
    {
        $slice = $this->config->ttl > 0 ? $this->config->ttl : 30;
        $remaining = $seconds;

        while ($remaining > 0 && !$this->serviceLocked) {
            $this->sleep(min($slice, $remaining));
            $remaining -= $slice;
            if ($this->isClosed()) {
                return;
            }
            if ($this->serviceLocked || $this->environmentHeld()) {
                continue;
            }

            $this->pollSyncOnce();
        }
    }

    private function pollSyncOnce(): void
    {
        try {
            $this->sync();
        } catch (
            NexusUnauthorizedException
            |NexusBillingException
            |NexusNotFoundException
            |NexusTenantDeletedException
            |NexusSessionExpiredException
            |NexusTokenSourceException $e
        ) {
            throw $e;
        } catch (NexusServiceLockedException $e) {
            $this->holdForLockedService($e);

            throw $e;
        } catch (NexusEnvironmentDisabledException $e) {
            $this->holdForDisabledEnvironment($e);
        } catch (\Exception $e) {
            if ($this->isClosed()) {
                return;
            }
            $this->logError('nexus: polling sync failed', ['error' => $e->getMessage()]);
        }
    }

    /** Seconds to wait out a quarantine, clamped to [5, MAX_QUARANTINE_DELAY_SECONDS]. */
    private function quarantineDelay(string $expiresAt): int
    {
        $expiry = $expiresAt !== '' ? strtotime($expiresAt) : false;
        if ($expiry === false) {
            return 5;
        }

        return min(max($expiry - $this->now(), 5), self::MAX_QUARANTINE_DELAY_SECONDS);
    }

    private function handleStreamEvent(string $eventType): void
    {
        $known = [
            'resync',
            'config.created', 'config.updated', 'config.deleted',
            'flag.created', 'flag.updated', 'flag.toggled', 'flag.deleted',
            'secret.created', 'secret.updated', 'secret.deleted',
        ];

        if (in_array($eventType, $known, true)) {
            $this->logDebug('nexus: SSE event received', ['event' => $eventType]);
            $this->sync();

            return;
        }

        if ($eventType === 'auth_expiring' && $this->config->wif !== null) {
            $this->logDebug('nexus: SSE event received', ['event' => $eventType]);

            try {
                $this->refreshSession();
            } catch (\Exception $e) {
                $this->afterFailedRefresh($e);
            }
        }
    }

    /**
     * @param int|int[]|null $cooldown
     *
     * @return non-empty-list<int>
     */
    private static function resolvePollingSchedule(int|array|null $cooldown): array
    {
        if ($cooldown === null) {
            return self::DEFAULT_POLLING_SCHEDULE;
        }
        if (is_int($cooldown)) {
            return [$cooldown * 60];
        }

        $schedule = array_values(array_map(static fn (int $minutes): int => $minutes * 60, $cooldown));
        if ($schedule === []) {
            throw new \InvalidArgumentException(
                'nexus: sseReconnectCooldown must not be an empty array - pass null for the default schedule',
            );
        }

        return $schedule;
    }

    /**
     * @param non-empty-list<int> $schedule
     */
    private static function pollingScheduleAt(array $schedule, int $attempt): int
    {
        return $schedule[min($attempt, count($schedule) - 1)];
    }

    // ── WIF ───────────────────────────────────────────────────────────────────

    public function refreshSession(): void
    {
        $this->requireOpen();
        $wif = $this->config->wif;
        if ($wif === null) {
            throw new NexusException('nexus: WIF not configured');
        }

        $credential = $this->resolveWifCredential($wif);

        if ($credential->isSession()) {
            $this->setSessionToken($credential->token());
            $this->sessionExpiresAt = $credential->expiresAt()
                ?? $this->now() + self::SESSION_ADOPTED_DEFAULT_TTL;
            $this->sessionRefreshAt = $this->sessionExpiresAt - self::SESSION_REFRESH_WINDOW;

            $this->logInfo('nexus: WIF session adopted', [
                'provider' => $this->resolvedProvider?->value,
                'expires_in' => $this->sessionExpiresAt - $this->now(),
            ]);

            return;
        }

        $op = 'WIF token exchange';
        $exchangeBody = Json::encode($credential->payload(), $op);

        $response = $this->transport->send(
            'POST',
            '/v1/auth/token-exchange',
            ['Content-Type' => self::CONTENT_TYPE_JSON],
            $exchangeBody,
            $op,
        );

        if ($response->getStatusCode() === 401) {
            throw new NexusUnauthorizedException('nexus: WIF token exchange rejected (HTTP 401)');
        }
        $error = ResponseMapper::toException($response, 'token-exchange', [200]);
        if ($error instanceof NexusEnvironmentDisabledException) {
            $this->holdForDisabledEnvironment($error);
        } elseif ($error instanceof NexusServiceLockedException) {
            $this->holdForLockedService($error);
        }
        if ($error !== null) {
            throw $error;
        }

        $body = Json::decodeArray(
            BodyReader::read($response->getBody(), self::SMALL_BODY_LIMIT, $op),
            $op,
        );

        $sessionToken = $body['session_token'] ?? null;
        if (!is_string($sessionToken) || $sessionToken === '') {
            throw new NexusException('nexus: WIF token exchange returned no session_token');
        }

        if (is_string($body['service_kind'] ?? null) && $body['service_kind'] !== '') {
            $this->serviceKind = $body['service_kind'];
        }

        $expiresIn = self::parseSessionTtl($body['expires_in'] ?? null);
        $now = $this->now();
        $lead = min(self::SESSION_REFRESH_WINDOW, intdiv($expiresIn, 2));

        $this->setSessionToken($sessionToken);
        $this->sessionExpiresAt = $now + $expiresIn;
        $this->sessionRefreshAt = $now + max(1, $expiresIn - $lead);

        $this->logInfo('nexus: WIF session established', [
            'provider' => $this->resolvedProvider?->value,
            'expires_in' => $expiresIn,
        ]);
    }

    /** Parse expires_in safely, defaulting non-positive/invalid values to 3600s and capping at MAX_SESSION_TTL. */
    private static function parseSessionTtl(mixed $raw): int
    {
        if (is_int($raw)) {
            $seconds = $raw;
        } elseif (is_string($raw) && ctype_digit($raw)) {
            $seconds = strlen($raw) > 10 ? self::MAX_SESSION_TTL : (int) $raw;
        } else {
            return 3600;
        }

        if ($seconds <= 0) {
            return 3600;
        }

        return min($seconds, self::MAX_SESSION_TTL);
    }

    private function resolveWifCredential(WifConfig $wif): WifCredential
    {
        $source = $wif->credentialSource;
        if ($source !== null) {
            return $this->invokeCredentialSource($source);
        }

        $context = $this->wifContext($wif);
        $this->resolvedProvider ??= $wif->provider === WifProvider::AUTO
            ? WifProvider::detect($context)
            : $wif->provider;

        return $this->resolvedProvider->resolve($context);
    }

    private function wifContext(WifConfig $wif): WifContext
    {
        return $this->wifContext ??= new WifContext(
            baseUrl: $this->config->baseUrl,
            clock: $this->clock,
            refreshWindow: self::SESSION_REFRESH_WINDOW,
            configuredAudience: $wif->audience,
            logger: $this->config->logger,
            awsIamExchange: $this->awsIamExchange,
        );
    }

    private function invokeCredentialSource(WifCredentialSource $source): WifCredential
    {
        try {
            return $source->credential();
        } catch (\Throwable $e) {
            $this->logError('nexus: the configured WIF credential source raised', [
                'error' => $e->getMessage(),
            ]);

            throw new NexusTokenSourceException($e);
        }
    }

    private function sessionToken(): ?string
    {
        return isset(self::$sessionTokens) ? (self::$sessionTokens[$this] ?? null) : null;
    }

    private function setSessionToken(#[\SensitiveParameter] string $token): void
    {
        self::$sessionTokens ??= new \WeakMap();
        self::$sessionTokens[$this] = $token;
    }

    private function clearSessionToken(): void
    {
        if (isset(self::$sessionTokens)) {
            unset(self::$sessionTokens[$this]);
        }
        $this->sessionExpiresAt = null;
        $this->sessionRefreshAt = null;
    }

    /** Current unix time from the (optionally overridden) wall clock. */
    private function now(): int
    {
        return ($this->clock)();
    }

    /** Monotonic steady clock in seconds; follows $this->clock when a test overrides it. */
    private function monotonicNow(): float
    {
        if ($this->clock !== $this->defaultClock) {
            return (float) ($this->clock)();
        }

        return hrtime(true) / 1_000_000_000;
    }

    private function sleep(int $seconds): void
    {
        if ($seconds <= 0) {
            return;
        }
        ($this->sleeper)($seconds);
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    /**
     * The current snapshot, refreshing it first when the TTL has elapsed.
     *
     * @return array<mixed>
     */
    private function cacheOrSync(): array
    {
        if (
            !$this->closed
            && $this->cache->isExpired()
            && !$this->environmentHeld()
            && !$this->serviceLocked
            && !$this->refreshHeld()
        ) {
            try {
                $this->sync();
            } catch (
                NexusUnauthorizedException
                |NexusBillingException
                |NexusNotFoundException
                |NexusTenantDeletedException
                |NexusSessionExpiredException $e
            ) {
                throw $e;
            } catch (NexusEnvironmentDisabledException $e) {
                $this->holdForDisabledEnvironment($e);
            } catch (NexusServiceLockedException $e) {
                $this->holdForLockedService($e);
            } catch (NexusQuarantinedException $e) {
                $this->refreshHeldUntil = $this->monotonicNow() + $this->quarantineDelay($e->expiresAt);
                $this->logError('nexus: refresh quarantined, serving the cached snapshot', [
                    'error' => $e->getMessage(),
                    'cached' => $this->cache->data() !== null,
                ]);
            } catch (NexusRateLimitedException $e) {
                $delay = min(
                    max($e->retryAfterSeconds ?? self::TRANSIENT_REFRESH_HOLD_SECONDS, 1),
                    self::MAX_QUARANTINE_DELAY_SECONDS,
                );
                $this->refreshHeldUntil = $this->monotonicNow() + $delay;
                $this->logError('nexus: refresh rate limited, serving the cached snapshot', [
                    'error' => $e->getMessage(),
                    'retry_after_seconds' => $delay,
                    'cached' => $this->cache->data() !== null,
                ]);
            } catch (\Throwable $e) {
                $this->refreshHeldUntil = $this->monotonicNow() + self::TRANSIENT_REFRESH_HOLD_SECONDS;
                $this->logError('nexus: refresh failed, serving the cached snapshot', [
                    'error' => $e->getMessage(),
                    'cached' => $this->cache->data() !== null,
                ]);
            }
        }

        return $this->cache->data() ?? [];
    }

    private function refreshHeld(): bool
    {
        return $this->refreshHeldUntil !== null && $this->monotonicNow() < $this->refreshHeldUntil;
    }

    /**
     * @return array<string, string>
     */
    private function applyAuth(): array
    {
        $this->requireOpen();
        if ($this->config->wif !== null) {
            if ($this->wifSessionNeedsRefresh()) {
                try {
                    $this->refreshSession();
                } catch (\Throwable $e) {
                    $this->afterFailedRefresh($e);
                }
            }

            $token = $this->sessionToken();
            if ($token !== null && $this->sessionValid()) {
                return ['Authorization' => 'Bearer ' . $token];
            }

            if ($this->config->apiKey() === '') {
                throw new NexusSessionExpiredException();
            }
        }

        return ['X-Nexus-API-Key' => $this->config->apiKey()];
    }

    /**
     * A refresh failed: lockdown/disabled/deleted always propagate immediately,
     * else keep a still-valid session, else fall back to a configured API key,
     * else fail closed with the refresh error as the cause.
     */
    private function afterFailedRefresh(\Throwable $e): void
    {
        if ($e instanceof NexusServiceLockedException) {
            $this->holdForLockedService($e);

            throw $e;
        }
        if ($e instanceof NexusEnvironmentDisabledException) {
            $this->holdForDisabledEnvironment($e);

            throw $e;
        }
        if ($e instanceof NexusTenantDeletedException) {
            throw $e;
        }

        if ($this->sessionValid()) {
            $this->logWarning('nexus: WIF refresh failed, the current session is used until it expires', [
                'error' => $e->getMessage(),
                'expires_in' => (int) $this->sessionExpiresAt - $this->now(),
            ]);

            return;
        }
        if ($this->config->apiKey() !== '') {
            $this->logError('nexus: WIF refresh failed, using the configured API key', [
                'error' => $e->getMessage(),
            ]);

            return;
        }

        throw $e instanceof NexusSessionExpiredException
            ? $e
            : new NexusSessionExpiredException(previous: $e);
    }

    private function sessionValid(): bool
    {
        return $this->sessionToken() !== null
            && $this->sessionExpiresAt !== null
            && $this->now() < $this->sessionExpiresAt;
    }

    private function wifSessionNeedsRefresh(): bool
    {
        if ($this->sessionToken() === null || $this->sessionExpiresAt === null) {
            return true;
        }

        $refreshAt = $this->sessionRefreshAt ?? ($this->sessionExpiresAt - self::SESSION_REFRESH_WINDOW);

        return $this->now() >= $refreshAt;
    }

    /** Hold background syncs for five minutes; the first refusal since the last success is logged. */
    private function holdForDisabledEnvironment(NexusEnvironmentDisabledException $e): void
    {
        $this->environmentHeldUntil = $this->monotonicNow() + self::ENVIRONMENT_HOLD_SECONDS;
        if ($this->environmentDisabledReported) {
            return;
        }
        $this->environmentDisabledReported = true;
        $this->logWarning('nexus: the environment is switched off in the Nexus console - serving the cached snapshot, retrying every 5 minutes', [
            'operation' => $e->operation,
        ]);
    }

    private function holdForLockedService(NexusServiceLockedException $e): void
    {
        if ($this->serviceLocked) {
            return;
        }
        $this->serviceLocked = true;
        $this->logWarning('nexus: the service is locked in the Nexus console (HTTP 423) - serving the cached snapshot and halting background sync', [
            'operation' => $e->operation,
        ]);
    }

    private function clearEnvironmentHold(): void
    {
        $this->environmentHeldUntil = null;
        $this->environmentDisabledReported = false;
        $this->serviceLocked = false;
    }

    private function environmentHeld(): bool
    {
        return $this->environmentHeldUntil !== null && $this->monotonicNow() < $this->environmentHeldUntil;
    }

    /**
     * Keep the current omissions and log the ones the previous sync did not report.
     *
     * @param list<SyncError> $current
     */
    private function recordSyncErrors(array $current): void
    {
        $fresh = SyncError::newSince($this->syncErrors, $current);
        $this->syncErrors = $current;
        if (!$this->config->logSyncErrors) {
            return;
        }
        foreach ($fresh as $e) {
            $this->logWarning('nexus: the server did not deliver a resource', [
                'code' => $e->code,
                'resource_type' => $e->resourceType,
                'key' => $e->key,
                'secret' => $e->secret,
                'detail' => $e->detail,
            ]);
        }
    }

    private function logStartupSummary(): void
    {
        $data = $this->cache->data() ?? [];
        $names = static fn (mixed $kind): array => self::startupNames(is_array($kind) ? array_keys($kind) : []);
        $configs = $names($data['configs'] ?? null);
        $secrets = $names($data['secrets'] ?? null);
        $flags = $names($data['flags'] ?? null);

        $this->logInfo('nexus: client ready', [
            'key_type' => $this->keyType,
            'service_kind' => $this->serviceKind,
            'ttl_seconds' => $this->config->ttl,
            'configs' => $configs,
            'secrets' => $secrets,
            'flags' => $flags,
        ]);

        if ($this->config->logger !== null || getenv(self::LOG_STARTUP_ENV) !== '1') {
            return;
        }
        $line = 'westyx-nexus: client loaded configs=[' . self::listed($configs) . '] '
            . 'secrets=[' . self::listed($secrets) . '] flags=[' . self::listed($flags) . ']';
        self::$startupSink ??= static function (string $line): void {
            self::writeToStderr($line);
        };
        (self::$startupSink)($line);
    }

    /**
     * Sorted, capped at STARTUP_NAMES_LIMIT with a `+N more` entry.
     *
     * @param array<int|string> $keys
     *
     * @return list<string>
     */
    private static function startupNames(array $keys): array
    {
        $names = array_map(static fn (int|string $k): string => (string) $k, $keys);
        sort($names, SORT_STRING);
        if (count($names) <= self::STARTUP_NAMES_LIMIT) {
            return $names;
        }

        return [...array_slice($names, 0, self::STARTUP_NAMES_LIMIT), '+' . (count($names) - self::STARTUP_NAMES_LIMIT) . ' more'];
    }

    /** @param list<string> $names */
    private static function listed(array $names): string
    {
        return str_replace(["\r", "\n"], ' ', implode(', ', $names));
    }

    private static function writeToStderr(string $line): void
    {
        if (\defined('STDERR')) {
            fwrite(\STDERR, $line . "\n");

            return;
        }
        error_log($line);
    }

    /**
     * @throws NexusPublicKeyException           when this client holds a public key
     * @throws NexusServiceKindMismatchException when this service has kind=frontend
     */
    private function assertSecretKey(): void
    {
        if ($this->keyType === 'pk') {
            throw new NexusPublicKeyException();
        }
        if ($this->serviceKind === 'frontend') {
            throw new NexusServiceKindMismatchException();
        }
    }

    private function detectKeyType(#[\SensitiveParameter] string $apiKey, bool $hasWif = false): string
    {
        if (str_starts_with($apiKey, 'wxp_')) {
            return 'pk';
        }
        if ($apiKey === '' && $hasWif) {
            return 'wif';
        }

        return 'sk';
    }

    // ── Logging ───────────────────────────────────────────────────────────────

    /** @param array<string, mixed> $context */
    private function logDebug(string $message, array $context): void
    {
        SafeLog::debug($this->config->logger, $message, $context);
    }

    /** @param array<string, mixed> $context */
    private function logInfo(string $message, array $context): void
    {
        SafeLog::info($this->config->logger, $message, $context);
    }

    /** @param array<string, mixed> $context */
    private function logWarning(string $message, array $context): void
    {
        SafeLog::warning($this->config->logger, $message, $context);
    }

    /** @param array<string, mixed> $context */
    private function logError(string $message, array $context): void
    {
        SafeLog::error($this->config->logger, $message, $context);
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'baseUrl' => $this->config->baseUrl,
            'keyType' => $this->keyType === '' ? 'none' : $this->keyType,
            'serviceKind' => $this->serviceKind,
            'wif' => ($this->resolvedProvider ?? $this->config->wif?->provider)?->value,
            'session' => $this->sessionToken() === null ? 'none' : 'held',
            'sessionExpiresAt' => $this->sessionExpiresAt,
            'cache' => $this->cache->__debugInfo(),
        ];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        return $this->__debugInfo();
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('nexus: NexusClient cannot be unserialized');
    }
}
