<?php

declare(strict_types=1);

namespace WestyxNexus;

use WestyxNexus\Exceptions\NexusException;

/**
 * Adapts a callable to WifCredentialSource.
 *
 * Not container-resolvable and not config-cacheable - a callable cannot be
 * var_export()ed. Use it when the client is constructed in code; implement the
 * interface directly for a Laravel binding.
 */
final class CallableWifCredentialSource implements WifCredentialSource
{
    /** @param \Closure(): WifCredential $factory */
    private function __construct(private readonly \Closure $factory)
    {
    }

    /** @param callable(): WifCredential $factory */
    public static function fromCallable(callable $factory): self
    {
        return new self(\Closure::fromCallable($factory));
    }

    /**
     * Adapt a callable that returns a raw OIDC token string.
     *
     * @param callable(): string $tokenSource
     */
    public static function oidc(callable $tokenSource): self
    {
        return new self(static function () use ($tokenSource): WifCredential {
            $token = $tokenSource();
            if ($token === '') {
                throw new NexusException(
                    'nexus: the configured WIF credential source returned no token - '
                    . 'it must return a non-empty OIDC token string',
                );
            }

            return WifCredential::oidcToken($token);
        });
    }

    public function credential(): WifCredential
    {
        return ($this->factory)();
    }
}
