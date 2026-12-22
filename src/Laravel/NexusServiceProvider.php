<?php

declare(strict_types=1);

namespace WestyxNexus\Laravel;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Support\DeferrableProvider;
use Illuminate\Support\ServiceProvider;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Log\LoggerInterface;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\WifConfig;
use WestyxNexus\WifCredentialSource;

/**
 * Registers the Nexus client in the Laravel container.
 */
class NexusServiceProvider extends ServiceProvider implements DeferrableProvider
{
    private const CONFIG_PATH = __DIR__ . '/../../config/nexus.php';

    public function register(): void
    {
        $this->mergeConfigFrom(self::CONFIG_PATH, 'nexus');

        $this->app->singleton(NexusClient::class, function (Container $app): NexusClient {
            return NexusClient::create(
                $this->buildConfig($app),
                $this->resolveOptional($app, ClientInterface::class),
                $this->resolveOptional($app, RequestFactoryInterface::class),
                $this->resolveOptional($app, StreamFactoryInterface::class),
            );
        });

        $this->app->alias(NexusClient::class, 'nexus');
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([self::CONFIG_PATH => $this->app->configPath('nexus.php')], 'nexus-config');
        }
    }

    /**
     * @return list<string>
     */
    public function provides(): array
    {
        return [NexusClient::class, 'nexus'];
    }

    private function buildConfig(Container $app): NexusConfig
    {
        $config = $this->configRepository($app);

        $apiKey = self::cfgString($config, 'nexus.api_key', '');

        $cooldown = $config->get('nexus.sse.reconnect_cooldown');
        if ($cooldown !== null && !is_int($cooldown) && !is_array($cooldown)) {
            $type = get_debug_type($cooldown);

            throw new \InvalidArgumentException(
                "nexus: nexus.sse.reconnect_cooldown must be an int, an array of ints, or null (got {$type})",
            );
        }

        return new NexusConfig(
            baseUrl: self::cfgString($config, 'nexus.base_url', ''),
            apiKey: $apiKey,
            ttl: self::cfgInt($config, 'nexus.ttl', 60),
            logger: $this->resolveLogger($app),
            wif: $this->buildWifConfig($config, $apiKey !== ''),
            sseReconnectCooldown: $cooldown,
            sseConnectTimeout: self::cfgInt($config, 'nexus.sse.connect_timeout', 10),
            sseIdleTimeout: self::cfgInt($config, 'nexus.sse.idle_timeout', 60),
            logSyncErrors: self::cfgBool($config, 'nexus.log_sync_errors', true),
            closedNetwork: self::cfgNullableBool($config, 'nexus.closed_network'),
            proxyPort: self::cfgNullableInt($config, 'nexus.proxy_port'),
            proxyUrl: self::cfgNullableString($config, 'nexus.proxy_url'),
            caCertFile: self::cfgNullableString($config, 'nexus.ca_cert_file'),
        );
    }

    /** Read a string config value, falling back to $default for any non-string. */
    private static function cfgString(Repository $config, string $key, string $default): string
    {
        $value = $config->get($key, $default);

        return is_string($value) ? $value : $default;
    }

    /** Read an optional string config value, returning null when unset or empty after trim. */
    private static function cfgNullableString(Repository $config, string $key): ?string
    {
        $value = $config->get($key);
        if ($value === null) {
            return null;
        }
        if (!is_string($value)) {
            $type = get_debug_type($value);

            throw new \InvalidArgumentException("nexus: {$key} must be a string or null (got {$type})");
        }
        if (preg_match('/[\x00-\x08\x0A-\x1F\x7F]/', $value) === 1) {
            throw new \InvalidArgumentException("nexus: {$key} contains invalid characters");
        }
        $trimmed = trim($value);

        return $trimmed === '' ? null : $trimmed;
    }

    /** Read an optional int config value, rejecting non-integer values by name. */
    private static function cfgNullableInt(Repository $config, string $key): ?int
    {
        $value = $config->get($key);
        if ($value === null || (is_string($value) && trim($value) === '')) {
            return null;
        }

        return self::parseInt($value, $key);
    }

    /** Read an optional boolean config value, returning null when unset or empty after trim. */
    private static function cfgNullableBool(Repository $config, string $key): ?bool
    {
        $value = $config->get($key);
        if ($value === null || (is_string($value) && trim($value) === '')) {
            return null;
        }

        return self::parseBool($value, $key);
    }

    /** Read an int config value; reject invalid non-integer values by name instead of silently coercing. */
    private static function cfgInt(Repository $config, string $key, int $default): int
    {
        $value = $config->get($key, $default);
        if ($value === null || $value === '') {
            return $default;
        }

        return self::parseInt($value, $key);
    }

    private static function parseInt(mixed $value, string $key): int
    {
        if (is_int($value)) {
            return $value;
        }
        if (is_string($value)) {
            $trimmed = trim($value);
            if (preg_match('/^-?\d+$/', $trimmed) === 1) {
                return (int) $trimmed;
            }
        }

        $type = get_debug_type($value);

        throw new \InvalidArgumentException("nexus: {$key} must be an integer (got {$type})");
    }

    /** Read a boolean config value, $default when unset. */
    private static function cfgBool(Repository $config, string $key, bool $default): bool
    {
        $value = $config->get($key, $default);

        return $value === null || $value === '' ? $default : self::parseBool($value, $key);
    }

    /** A boolean or its env-string spelling; anything else is rejected by name. */
    private static function parseBool(mixed $value, string $key): bool
    {
        $parsed = is_bool($value) ? $value : filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
        if ($parsed === null) {
            $type = get_debug_type($value);

            throw new \InvalidArgumentException("nexus: {$key} must be a boolean (got {$type})");
        }

        return $parsed;
    }

    private function buildWifConfig(Repository $config, bool $hasApiKey): ?WifConfig
    {
        if (!self::wifEnabled($config->get('nexus.wif.enabled'), $hasApiKey)) {
            return null;
        }

        $source = $config->get('nexus.wif.credential_source');
        if (is_string($source) && $source !== '') {
            // Verify the class implements WifCredentialSource BEFORE instantiating via container.
            if (!is_a($source, WifCredentialSource::class, true)) {
                throw new NexusException(
                    'nexus: wif.credential_source must implement ' . WifCredentialSource::class,
                );
            }
            $source = $this->app->make($source);
        }

        return WifConfig::fromArray([
            'provider' => $config->get('nexus.wif.provider', 'auto'),
            'credential_source' => $source,
            'aws_region' => $config->get('nexus.wif.aws_region', ''),
            'audience' => $config->get('nexus.wif.audience', ''),
        ]);
    }

    /**
     * NEXUS_WIF_ENABLED when set; unset, WIF exactly when no API key is configured.
     */
    private static function wifEnabled(mixed $setting, bool $hasApiKey): bool
    {
        if ($setting === null || $setting === '') {
            return !$hasApiKey;
        }

        return self::parseBool($setting, 'nexus.wif.enabled');
    }

    private function resolveLogger(Container $app): ?LoggerInterface
    {
        $channel = $this->configRepository($app)->get('nexus.log_channel');

        if (is_string($channel) && $channel !== '' && $app->bound('log')) {
            $manager = $app->make('log');
            if (is_object($manager) && method_exists($manager, 'channel')) {
                $logger = $manager->channel($channel);

                return $logger instanceof LoggerInterface ? $logger : null;
            }
        }

        return $this->resolveOptional($app, LoggerInterface::class);
    }

    private function configRepository(Container $app): Repository
    {
        $config = $app->make('config');
        if (!$config instanceof Repository) {
            throw new NexusException('nexus: the application container has no configuration repository bound');
        }

        return $config;
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $abstract
     *
     * @return T|null
     */
    private function resolveOptional(Container $app, string $abstract): ?object
    {
        if (!$app->bound($abstract)) {
            return null;
        }

        $resolved = $app->make($abstract);

        return $resolved instanceof $abstract ? $resolved : null;
    }
}
