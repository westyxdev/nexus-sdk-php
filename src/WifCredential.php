<?php

declare(strict_types=1);

namespace WestyxNexus;

use WestyxNexus\Exceptions\NexusException;

/**
 * What a WIF resolution produced.
 *
 * Two shapes, and the difference is a network call: an exchange payload is
 * posted to /v1/auth/token-exchange for a session, while a session credential
 * IS the session - the developer provider's token was already exchanged by the
 * CLI. Exactly one shape is ever set.
 *
 * Credential material is held in static WeakMaps rather than object properties,
 * so var_export() has no token or signed header to render.
 */
final class WifCredential
{
    /** @var \WeakMap<self, array<string, mixed>> */
    private static \WeakMap $exchangePayloads;

    /** @var \WeakMap<self, string> */
    private static \WeakMap $sessionTokens;

    /**
     * @param array<string, mixed>|null $exchangePayload
     */
    private function __construct(
        #[\SensitiveParameter]
        ?array $exchangePayload,
        #[\SensitiveParameter]
        ?string $sessionToken,
        private readonly ?int $sessionExpiresAt,
        private readonly bool $isSession,
    ) {
        self::$exchangePayloads ??= new \WeakMap();
        self::$sessionTokens ??= new \WeakMap();

        if ($exchangePayload !== null) {
            self::$exchangePayloads[$this] = $exchangePayload;
        }
        if ($sessionToken !== null) {
            self::$sessionTokens[$this] = $sessionToken;
        }
    }

    public static function oidcToken(#[\SensitiveParameter] string $token): self
    {
        if (trim($token) === '') {
            throw new NexusException('nexus: a WIF credential must carry a non-empty OIDC token string');
        }

        return new self(['oidc_token' => trim($token)], null, null, false);
    }

    /**
     * A complete, provider-specific exchange body - the aws_iam signed request.
     *
     * @param array<string, mixed> $payload
     */
    public static function exchangePayload(#[\SensitiveParameter] array $payload): self
    {
        if ($payload === []) {
            throw new NexusException('nexus: a WIF exchange payload must not be empty');
        }

        return new self($payload, null, null, false);
    }

    /**
     * An already-issued Nexus session token, used directly as the Bearer.
     *
     * @param int|null $expiresAt unix expiry; null when it cannot be determined
     */
    public static function sessionToken(#[\SensitiveParameter] string $token, ?int $expiresAt): self
    {
        if (trim($token) === '') {
            throw new NexusException('nexus: a WIF session credential must carry a non-empty session token');
        }

        return new self(null, trim($token), $expiresAt, true);
    }

    public function isSession(): bool
    {
        return $this->isSession;
    }

    /** @return array<string, mixed> */
    public function payload(): array
    {
        $payload = isset(self::$exchangePayloads) ? (self::$exchangePayloads[$this] ?? null) : null;

        return $payload
            ?? throw new NexusException('nexus: this WIF credential is a session token, not an exchange payload');
    }

    public function token(): string
    {
        $token = isset(self::$sessionTokens) ? (self::$sessionTokens[$this] ?? null) : null;

        return $token
            ?? throw new NexusException('nexus: this WIF credential is an exchange payload, not a session token');
    }

    public function expiresAt(): ?int
    {
        return $this->sessionExpiresAt;
    }

    public function __clone(): void
    {
        throw new \LogicException('nexus: WifCredential cannot be cloned');
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        $payload = isset(self::$exchangePayloads) ? (self::$exchangePayloads[$this] ?? null) : null;

        return [
            'shape' => $this->isSession ? 'session' : 'exchange',
            'payloadKeys' => $payload === null ? null : array_keys($payload),
            'expiresAt' => $this->sessionExpiresAt,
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
        throw new \LogicException('nexus: WifCredential cannot be unserialized');
    }
}
