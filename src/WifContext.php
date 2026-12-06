<?php

declare(strict_types=1);

namespace WestyxNexus;

use Psr\Log\LoggerInterface;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Http\AzureEntraTokenClient;
use WestyxNexus\Http\MetadataClient;

/**
 * Everything a WIF resolution needs from the client.
 *
 * The collaborators are lazily constructed so the common path costs nothing,
 * and injectable so a test drives detection, expiry and metadata without
 * touching the network or the machine's real config directory.
 */
final class WifContext
{
    private ?MetadataClient $resolvedMetadata = null;

    private ?DevCredentials $resolvedDevCredentials = null;

    private ?AzureEntraTokenClient $resolvedEntraTokenClient = null;

    /**
     * @param \Closure(): int $clock
     * @param int             $refreshWindow seconds; the client refreshes this far ahead of expiry,
     *                                       so a credential must outlive `usableFrom()` to be chosen
     */
    public function __construct(
        public readonly string $baseUrl,
        private readonly \Closure $clock,
        private readonly int $refreshWindow,
        private readonly string $configuredAudience = '',
        private readonly ?LoggerInterface $logger = null,
        ?MetadataClient $metadata = null,
        ?DevCredentials $devCredentials = null,
        private readonly ?AwsIamExchange $awsIamExchange = null,
        ?AzureEntraTokenClient $entraTokenClient = null,
        private readonly bool $allowLoopbackEntraHttp = false,
        /** @internal test seam for overriding the Kubernetes token path */
        private readonly ?string $k8sTokenPath = null,
    ) {
        $this->resolvedMetadata = $metadata;
        $this->resolvedDevCredentials = $devCredentials;
        $this->resolvedEntraTokenClient = $entraTokenClient;
    }

    /**
     * The audience to request from a provider that issues one.
     *
     * An unset audience means the Nexus default, which is what GCP's trust
     * policy expects. The Azure IMDS path refuses that default rather than
     * sending a resource Azure AD is known to reject - see
     * `WifProvider::fetchToken()`.
     */
    public function audience(): string
    {
        return $this->configuredAudience === ''
            ? WifProvider::DEFAULT_AUDIENCE
            : $this->configuredAudience;
    }

    public function now(): int
    {
        return ($this->clock)();
    }

    /**
     * The instant a credential must outlive to be worth installing. Accepting
     * one inside the refresh window would install a session the very next
     * request treats as expiring, re-reading its source every time.
     */
    public function usableFrom(): int
    {
        return $this->now() + $this->refreshWindow;
    }

    public function logger(): ?LoggerInterface
    {
        return $this->logger;
    }

    public function metadata(): MetadataClient
    {
        return $this->resolvedMetadata ??= new MetadataClient();
    }

    public function devCredentials(): DevCredentials
    {
        return $this->resolvedDevCredentials ??= new DevCredentials(null, $this->logger);
    }

    public function entraTokenClient(): AzureEntraTokenClient
    {
        return $this->resolvedEntraTokenClient ??= new AzureEntraTokenClient();
    }

    public function allowLoopbackEntraHttp(): bool
    {
        return $this->allowLoopbackEntraHttp;
    }

    /** @internal */
    public function k8sTokenPath(): string
    {
        return $this->k8sTokenPath ?? WifProvider::DEFAULT_K8S_TOKEN_PATH;
    }

    /**
     * The aws_iam exchange builder, resolved by the client at construction so a
     * missing aws/aws-sdk-php or an unresolvable region fails fast.
     */
    public function requireAwsIamExchange(): AwsIamExchange
    {
        return $this->awsIamExchange
            ?? throw new NexusException(
                'nexus: the aws_iam provider was selected but its exchange builder was not prepared - '
                . 'select provider aws_iam on WifConfig rather than reaching the provider directly',
            );
    }
}
