<?php

declare(strict_types=1);

namespace WestyxNexus;

use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Http\AzureEntraTokenClient;
use WestyxNexus\Http\MetadataClient;

/**
 * The workload identity providers the SDK can authenticate with.
 */
enum WifProvider: string
{
    case KUBERNETES = 'kubernetes';
    case AWS = 'aws';
    case AWS_IAM = 'aws_iam';
    case GCP = 'gcp';
    case AZURE = 'azure';
    case DEVELOPER = 'developer';
    case AUTO = 'auto';

    /**
     * Audience requested when none is configured. Azure AD rejects it, which is
     * why the IMDS path refuses to send it.
     */
    public const DEFAULT_AUDIENCE = 'westyx-nexus';

    public const DEFAULT_K8S_TOKEN_PATH = '/var/run/secrets/kubernetes.io/serviceaccount/token';

    /** Cap on projected OIDC token files read from disk (64 KiB). */
    private const MAX_TOKEN_FILE_BYTES = 65536;

    /** GCE metadata server - issues Google-signed OIDC identity tokens. */
    private const GCP_METADATA_IDENTITY_URL =
        'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity';
    private const GCP_METADATA_ROOT_URL =
        'http://metadata.google.internal/computeMetadata/v1/';

    /** Azure IMDS - issues managed-identity tokens for a named resource. */
    private const AZURE_IMDS_TOKEN_URL =
        'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01';
    private const AZURE_IMDS_PROBE_URL =
        'http://169.254.169.254/metadata/instance?api-version=2018-02-01';

    private const PROBE_TIMEOUT = 1;
    private const TOKEN_TIMEOUT = 5;

    public static function fromWire(string $raw): self
    {
        $provider = self::tryFrom(strtolower(trim($raw)));
        if ($provider === null) {
            throw new NexusException(sprintf(
                'nexus: unknown WIF provider "%s" - accepted values are %s',
                $raw,
                self::acceptedList(),
            ));
        }

        return $provider;
    }

    /** The accepted wire values, for an error message. */
    public static function acceptedList(): string
    {
        return implode(', ', array_map(static fn (self $p): string => $p->value, self::cases()));
    }

    /**
     * @return list<self>
     */
    public static function probeOrder(): array
    {
        return [self::AWS, self::AZURE, self::KUBERNETES, self::GCP, self::DEVELOPER];
    }

    /**
     * @throws NexusException when nothing matches, naming what was probed
     */
    public static function detect(WifContext $context): self
    {
        if (self::envFileExists('AWS_WEB_IDENTITY_TOKEN_FILE')) {
            return self::AWS;
        }
        if (self::envFileExists('AZURE_FEDERATED_TOKEN_FILE')) {
            return self::AZURE;
        }
        if (is_file($context->k8sTokenPath())) {
            return self::KUBERNETES;
        }
        if (self::probeGcpMetadata($context->metadata())) {
            return self::GCP;
        }
        if (self::probeAzureImds($context->metadata())) {
            return self::AZURE;
        }
        if (self::DEVELOPER->isAvailable($context)) {
            return self::DEVELOPER;
        }

        throw new NexusException(sprintf(
            'nexus: no WIF provider could be detected - probed %s (azure twice: its projected token '
            . 'file, then IMDS). Select one explicitly with new WifConfig(provider: WifProvider::…), '
            . 'or run `westyx dev setup` for local development.',
            implode(', ', array_map(static fn (self $p): string => $p->value, self::probeOrder())),
        ));
    }

    public function isAvailable(WifContext $context): bool
    {
        return match ($this) {
            self::KUBERNETES => is_file($context->k8sTokenPath()),
            self::AWS => self::envFileExists('AWS_WEB_IDENTITY_TOKEN_FILE'),
            self::GCP => self::probeGcpMetadata($context->metadata()),
            self::AZURE => self::envFileExists('AZURE_FEDERATED_TOKEN_FILE')
                || self::probeAzureImds($context->metadata()),
            self::DEVELOPER => $context->devCredentials()->hasCredentialFor($context->baseUrl),
            self::AWS_IAM, self::AUTO => false,
        };
    }

    public function resolve(WifContext $context): WifCredential
    {
        return match ($this) {
            self::KUBERNETES,
            self::AWS,
            self::GCP,
            self::AZURE => WifCredential::oidcToken($this->fetchToken($context)),
            self::AWS_IAM => WifCredential::exchangePayload($context->requireAwsIamExchange()->payload()),
            self::DEVELOPER => $context->devCredentials()
                ->credentialFor($context->baseUrl, $context->usableFrom()),
            self::AUTO => throw new NexusException(
                'nexus: WifProvider::AUTO must be resolved through WifProvider::detect() before a credential is produced',
            ),
        };
    }

    /** The raw OIDC token for the providers that have one. */
    public function fetchToken(WifContext $context): string
    {
        return match ($this) {
            self::KUBERNETES => self::readFile($context->k8sTokenPath()),
            self::AWS => self::readFile(
                getenv('AWS_WEB_IDENTITY_TOKEN_FILE') ?: throw new NexusException('AWS_WEB_IDENTITY_TOKEN_FILE not set'),
            ),
            self::GCP => self::fetchGcpMetadataToken($context->metadata(), $context->audience()),
            self::AZURE => self::fetchAzureToken($context),
            self::AWS_IAM => throw new NexusException(
                'nexus: the aws_iam provider signs an STS request rather than reading an OIDC token - use resolve()',
            ),
            self::DEVELOPER => throw new NexusException(
                'nexus: the developer provider yields an already-issued Nexus session token rather than an OIDC token - use resolve()',
            ),
            self::AUTO => throw new NexusException(
                'nexus: WifProvider::AUTO must be resolved through WifProvider::detect() first',
            ),
        };
    }

    /**
     * AKS Workload Identity when $AZURE_FEDERATED_TOKEN_FILE is set (exchanging
     * at Entra ID's v2.0 token endpoint via client_assertion when audience is
     * api://<client-id>, or returning the projected JWT directly otherwise),
     * falling back to an Azure IMDS managed-identity token.
     */
    private static function fetchAzureToken(WifContext $context): string
    {
        $path = getenv('AZURE_FEDERATED_TOKEN_FILE');
        if (is_string($path) && $path !== '') {
            $audience = $context->audience();
            if (str_starts_with(trim($audience), AzureEntraTokenClient::API_AUDIENCE_PREFIX)) {
                return self::fetchAzureEntraToken($context, $path, $audience);
            }

            return self::readFile($path);
        }

        $audience = $context->audience();
        if (!AzureEntraTokenClient::isValidApiAudience($audience)) {
            throw new NexusException(
                'nexus: the Azure IMDS path requires WifConfig::$audience set to your app '
                . "registration's Application ID URI (api://<client-id>) with no whitespace",
            );
        }

        $url = self::AZURE_IMDS_TOKEN_URL . '&resource=' . rawurlencode($audience);
        [$status, $body] = $context->metadata()->request('GET', $url, ['Metadata' => 'true'], self::TOKEN_TIMEOUT);

        if ($status !== 200) {
            throw new NexusException('nexus: Azure IMDS returned HTTP ' . $status);
        }

        $decoded = json_decode($body, true);
        $token = is_array($decoded) && is_string($decoded['access_token'] ?? null)
            ? trim($decoded['access_token'])
            : '';
        if ($token === '') {
            throw new NexusException('nexus: Azure IMDS returned an empty access_token');
        }

        return $token;
    }

    private static function fetchAzureEntraToken(WifContext $context, string $tokenPath, string $audience): string
    {
        if (!AzureEntraTokenClient::isValidApiAudience($audience)) {
            throw new NexusException(
                'nexus: the AKS Entra ID path requires WifConfig::$audience set to your app '
                . "registration's Application ID URI (api://<client-id>) with no whitespace",
            );
        }

        $clientId = AzureEntraTokenClient::validateClientId(self::envString('AZURE_CLIENT_ID'));
        $tenantId = AzureEntraTokenClient::validateTenantId(self::envString('AZURE_TENANT_ID'));
        $authorityHost = AzureEntraTokenClient::validateAuthorityHost(
            self::envString('AZURE_AUTHORITY_HOST'),
            $context->allowLoopbackEntraHttp(),
        );

        $assertion = AzureEntraTokenClient::validateOidcToken(self::readFile($tokenPath));

        return $context->entraTokenClient()->exchange($authorityHost, $tenantId, $clientId, $audience, $assertion);
    }

    private static function envString(string $name): string
    {
        $value = getenv($name);

        return is_string($value) ? $value : '';
    }

    private static function fetchGcpMetadataToken(MetadataClient $metadata, string $audience): string
    {
        $url = self::GCP_METADATA_IDENTITY_URL . '?audience=' . rawurlencode($audience);
        [$status, $body] = $metadata->request('GET', $url, ['Metadata-Flavor' => 'Google'], self::TOKEN_TIMEOUT);

        if ($status !== 200) {
            throw new NexusException(
                'nexus: failed to fetch GCP metadata identity token (HTTP ' . $status . ')',
            );
        }

        $token = trim($body);
        if ($token === '') {
            throw new NexusException('nexus: GCP metadata returned an empty identity token');
        }

        return $token;
    }

    private static function probeGcpMetadata(MetadataClient $metadata): bool
    {
        [$status, , $headers] = $metadata->requestWithHeaders(
            'GET',
            self::GCP_METADATA_ROOT_URL,
            ['Metadata-Flavor' => 'Google'],
            self::PROBE_TIMEOUT,
        );

        return $status === 200 && strtolower($headers['metadata-flavor'] ?? '') === 'google';
    }

    private static function probeAzureImds(MetadataClient $metadata): bool
    {
        [$status] = $metadata->request('GET', self::AZURE_IMDS_PROBE_URL, ['Metadata' => 'true'], self::PROBE_TIMEOUT);

        return $status === 200;
    }

    /** Return true when the named env var points at a safe local regular file. */
    private static function envFileExists(string $envName): bool
    {
        $path = getenv($envName);

        return is_string($path) && self::isSafeLocalPath($path) && is_file($path);
    }

    /** Reject PHP stream wrappers (phar://, http://, php://) and NUL bytes before filesystem calls. */
    private static function isSafeLocalPath(string $path): bool
    {
        return $path !== '' && !str_contains($path, "\0") && !str_contains($path, '://');
    }

    private static function readFile(string $path): string
    {
        if (!self::isSafeLocalPath($path)) {
            throw new NexusException('nexus: WIF token file path must be a local filesystem path');
        }
        if (!is_file($path)) {
            throw new NexusException("Cannot read WIF token from: {$path}");
        }

        $content = @file_get_contents($path, false, null, 0, self::MAX_TOKEN_FILE_BYTES + 1);
        if ($content === false) {
            throw new NexusException("Cannot read WIF token from: {$path}");
        }
        if (strlen($content) > self::MAX_TOKEN_FILE_BYTES) {
            throw new NexusException('nexus: WIF token file exceeded the ' . self::MAX_TOKEN_FILE_BYTES . ' byte limit');
        }

        return trim($content);
    }
}
