<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\Support;

use Illuminate\Container\Container;
use Illuminate\Contracts\Foundation\Application;

/**
 * A minimal Laravel application for exercising the service provider.
 *
 * Laravel hands a service provider the full application object, and the
 * provider is written against that contract - so the tests use it too, rather
 * than a bare container that would leave the contract untested.
 *
 * Only the methods the provider actually calls do anything. Everything else
 * raises, which keeps the double honest: if the provider ever starts depending
 * on more of the framework, a test fails and says exactly which method it was,
 * instead of silently passing against a permissive stub.
 */
final class TestApplication extends Container implements Application
{
    public bool $console = false;

    /** @var array<string, string> */
    public array $publishedPaths = [];

    public function __construct(private readonly string $basePath = '/app')
    {
    }

    // ── What the provider uses ────────────────────────────────────────────────

    public function runningInConsole(): bool
    {
        return $this->console;
    }

    public function configPath($path = ''): string
    {
        return $this->basePath . '/config' . ($path === '' ? '' : '/' . $path);
    }

    public function basePath($path = ''): string
    {
        return $this->basePath . ($path === '' ? '' : '/' . $path);
    }

    // ── Everything else ───────────────────────────────────────────────────────

    public function version(): string
    {
        return 'test';
    }

    public function bootstrapPath($path = ''): string
    {
        return $this->unsupported(__FUNCTION__);
    }

    public function databasePath($path = ''): string
    {
        return $this->unsupported(__FUNCTION__);
    }

    public function langPath($path = ''): string
    {
        return $this->unsupported(__FUNCTION__);
    }

    public function publicPath($path = ''): string
    {
        return $this->unsupported(__FUNCTION__);
    }

    public function resourcePath($path = ''): string
    {
        return $this->unsupported(__FUNCTION__);
    }

    public function storagePath($path = ''): string
    {
        return $this->unsupported(__FUNCTION__);
    }

    /**
     * @param string|string[] ...$environments
     */
    public function environment(...$environments): string
    {
        return 'testing';
    }

    public function runningUnitTests(): bool
    {
        return true;
    }

    public function hasDebugModeEnabled(): bool
    {
        return false;
    }

    public function maintenanceMode(): mixed
    {
        return $this->unsupported(__FUNCTION__);
    }

    public function isDownForMaintenance(): bool
    {
        return false;
    }

    public function registerConfiguredProviders(): void
    {
        $this->unsupported(__FUNCTION__);
    }

    public function register($provider, $force = false): mixed
    {
        return $this->unsupported(__FUNCTION__);
    }

    public function registerDeferredProvider($provider, $service = null): void
    {
        $this->unsupported(__FUNCTION__);
    }

    public function resolveProvider($provider): mixed
    {
        return $this->unsupported(__FUNCTION__);
    }

    public function boot(): void
    {
        $this->unsupported(__FUNCTION__);
    }

    public function booting($callback): void
    {
        $this->unsupported(__FUNCTION__);
    }

    public function booted($callback): void
    {
        $this->unsupported(__FUNCTION__);
    }

    /**
     * @param string[] $bootstrappers
     */
    public function bootstrapWith(array $bootstrappers): void
    {
        $this->unsupported(__FUNCTION__);
    }

    public function getLocale(): string
    {
        return 'en';
    }

    public function getNamespace(): string
    {
        return 'App\\';
    }

    /**
     * @return array<int, mixed>
     */
    public function getProviders($provider): array
    {
        return [];
    }

    public function hasBeenBootstrapped(): bool
    {
        return true;
    }

    public function loadDeferredProviders(): void
    {
        $this->unsupported(__FUNCTION__);
    }

    public function setLocale($locale): void
    {
        $this->unsupported(__FUNCTION__);
    }

    public function shouldSkipMiddleware(): bool
    {
        return false;
    }

    public function terminating($callback): mixed
    {
        return $this->unsupported(__FUNCTION__);
    }

    public function terminate(): void
    {
        $this->unsupported(__FUNCTION__);
    }

    /**
     * @return never
     */
    private function unsupported(string $method): mixed
    {
        throw new \BadMethodCallException(
            "TestApplication::{$method}() is not implemented - the provider is not expected to call it",
        );
    }
}
