<?php

declare(strict_types=1);

namespace WestyxNexus;

use WestyxNexus\Exceptions\NexusException;

final class WifConfig
{
    public function __construct(
        /**
         * The workload identity provider. `WifProvider::AUTO` probes the
         * environment; every other case selects one explicitly.
         *
         * The type is the validation: an enum case is a constant expression, so
         * it is legal as a default here, and under strict_types anything else is
         * a TypeError raised by this constructor rather than a failure deferred
         * to the first request.
         */
        public readonly WifProvider $provider = WifProvider::AUTO,
        /**
         * Supplies the credential instead of the SDK's own resolution. When set
         * it is the sole resolver: no provider is detected and no provider
         * branch runs.
         */
        public readonly ?WifCredentialSource $credentialSource = null,
        /**
         * Optional AWS region for the aws_iam provider's STS endpoint
         * (sts.<region>.amazonaws.com). When empty the region is resolved from
         * the standard AWS configuration chain (AWS_REGION / AWS_DEFAULT_REGION,
         * shared config, then the EC2 IMDS fallback). Only used by aws_iam.
         */
        public readonly string $awsRegion = '',
        /**
         * Audience requested from the provider that issues the token.
         *
         * Empty means the Nexus default, which is what a GCP trust policy
         * expects. For Azure, set this to your app registration's Application
         * ID URI (`api://<client-id>`): on AKS Workload Identity (when
         * `$AZURE_FEDERATED_TOKEN_FILE` is set) it triggers the Entra ID v2.0
         * `client_assertion` exchange for `<audience>/.default`, while on Azure
         * IMDS it is required as the target resource. Omitting `api://` on AKS
         * sends the projected token file directly for backward compatibility.
         * Kubernetes and AWS projected tokens carry the audience configured in
         * the pod spec; this field is informational there.
         */
        public readonly string $audience = '',
    ) {
    }

    /**
     * Build a config from configuration-file values.
     *
     * The provider string is funnelled through `WifProvider::fromWire()`, so a
     * typo in an environment variable is reported while the configuration is
     * being read - naming the value and the accepted set - rather than
     * surfacing on the first Nexus access.
     *
     * @param array<string, mixed> $values
     */
    public static function fromArray(array $values): self
    {
        $provider = $values['provider'] ?? null;
        if ($provider instanceof WifProvider) {
            $resolved = $provider;
        } elseif (is_string($provider) && trim($provider) !== '') {
            $resolved = WifProvider::fromWire($provider);
        } elseif ($provider === null || $provider === '') {
            $resolved = WifProvider::AUTO;
        } else {
            throw new NexusException(
                'nexus: wif.provider must be a WifProvider or one of ' . WifProvider::acceptedList(),
            );
        }

        $source = $values['credential_source'] ?? null;
        if ($source !== null && !$source instanceof WifCredentialSource) {
            throw new NexusException(
                'nexus: wif.credential_source must implement ' . WifCredentialSource::class,
            );
        }

        return new self(
            provider: $resolved,
            credentialSource: $source,
            awsRegion: is_string($values['aws_region'] ?? null) ? $values['aws_region'] : '',
            audience: is_string($values['audience'] ?? null) ? $values['audience'] : '',
        );
    }
}
