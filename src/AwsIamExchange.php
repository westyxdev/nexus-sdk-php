<?php

declare(strict_types=1);

namespace WestyxNexus;

use Aws\Credentials\CredentialProvider;
use Aws\Credentials\CredentialsInterface;
use Aws\Signature\SignatureV4;
use Http\Discovery\Exception\NotFoundException as DiscoveryNotFoundException;
use Http\Discovery\Psr17FactoryDiscovery;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Http\MetadataClient;

/**
 * Builds the token-exchange payload for the aws_iam WIF provider.
 *
 * The aws_iam provider implements the STS GetCallerIdentity "signed request"
 * pattern: the SDK builds and SigV4-signs a GetCallerIdentity request with the
 * workload's IAM credentials but never sends it to AWS. The signed headers and
 * body are posted to Nexus, which replays them against a pinned AWS STS
 * endpoint; a valid signature proves the caller's IAM role, which Nexus matches
 * against an aws_iam trust policy. This is the WIF path for AWS compute that has
 * IAM credentials but no OIDC token (ECS/Fargate, Lambda, plain EC2).
 *
 * Requires the optional aws/aws-sdk-php package (composer suggest, not a hard
 * dependency): the credential and region chains and the SigV4 signer all come
 * from it. When the package is absent an actionable exception is thrown naming
 * the exact command to install it.
 */
final class AwsIamExchange
{
    private const SERVER_ID_HEADER = 'X-Nexus-Server-ID';
    private const STS_BODY = 'Action=GetCallerIdentity&Version=2011-06-15';

    /**
     * @param \Closure(): \GuzzleHttp\Promise\PromiseInterface $credentialsProvider Resolves the
     *        current AWS credentials. Cached and auto-refreshing; invoked once
     *        per session refresh so a fresh signature (and X-Amz-Date) is
     *        produced every time - keeping the SigV4 timestamp inside STS's
     *        ~15-minute validity window.
     */
    private function __construct(
        private readonly \Closure $credentialsProvider,
        private readonly string $region,
        private readonly string $serverId,
        private readonly RequestFactoryInterface $requestFactory,
        private readonly StreamFactoryInterface $streamFactory,
    ) {
    }

    /**
     * The value the backend compares the signed X-Nexus-Server-ID against: the
     * exchange request's Host header, which carries a port only when it is not
     * the scheme's default. `parse_url` normalises neither host case nor port.
     * Deliberately unlike DevCredentials::endpointKey(), which appends the
     * default port - the Host header omits it.
     */
    public static function serverIdFromBaseUrl(string $baseUrl): string
    {
        $parts = parse_url($baseUrl);
        if (!is_array($parts) || !is_string($parts['host'] ?? null)) {
            return '';
        }
        $scheme = strtolower(is_string($parts['scheme'] ?? null) ? $parts['scheme'] : 'https');
        $default = $scheme === 'http' ? 80 : 443;
        $port = is_int($parts['port'] ?? null) ? $parts['port'] : null;

        return strtolower($parts['host']) . ($port === null || $port === $default ? '' : ':' . $port);
    }

    /**
     * Construct the exchange builder for the aws_iam provider.
     *
     * The signed X-Nexus-Server-ID is the base URL's host plus its non-default
     * port (see serverIdFromBaseUrl) - the same Host the exchange request is
     * addressed to - so the backend can verify it against the request itself,
     * and a captured signed request is valid for this one service only. Nothing
     * about it is user-configurable.
     *
     * Region resolution order: the explicit WifConfig::$awsRegion, then the
     * standard AWS chain (AWS_REGION / AWS_DEFAULT_REGION, shared config), then
     * the EC2 IMDS region fallback (plain EC2 - a primary aws_iam use case -
     * does not export AWS_REGION, unlike ECS/Lambda).
     *
     * @throws NexusException when aws/aws-sdk-php is not installed, the base
     *         host is empty, or no region can be resolved.
     */
    public static function create(
        WifConfig $wif,
        string $baseHost,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
        ?MetadataClient $metadata = null,
    ): self {
        if (!class_exists(SignatureV4::class) || !class_exists(CredentialProvider::class)) {
            throw new NexusException(
                'nexus: the aws_iam WIF provider requires the aws/aws-sdk-php package. '
                . 'Install it with: composer require aws/aws-sdk-php',
            );
        }

        $serverId = trim($baseHost);
        if ($serverId === '') {
            throw new NexusException(
                'nexus: the aws_iam provider could not derive the server-id from the base URL host',
            );
        }

        // The default credential chain: env vars, shared config/credentials
        // files, ECS/EKS container credentials, and the EC2 instance profile
        // (IMDS). memoize() caches and transparently refreshes rotating
        // credentials so we resolve the chain only once.
        /** @var callable(): \GuzzleHttp\Promise\PromiseInterface $provider */
        $provider = CredentialProvider::memoize(CredentialProvider::defaultProvider());

        $region = trim($wif->awsRegion);
        if ($region === '') {
            $region = self::resolveRegion($metadata ?? new MetadataClient());
        }
        if ($region === '') {
            throw new NexusException(
                'nexus: no AWS region configured for the aws_iam provider - set '
                . 'WifConfig::$awsRegion or the standard AWS region configuration (AWS_REGION)',
            );
        }
        if (preg_match('/^[a-z0-9-]{1,64}$/', $region) !== 1) {
            throw new NexusException(
                'nexus: invalid AWS region for the aws_iam provider - must match /^[a-z0-9-]+$/',
            );
        }

        try {
            $resolvedRequestFactory = $requestFactory ?? Psr17FactoryDiscovery::findRequestFactory();
            $resolvedStreamFactory = $streamFactory ?? Psr17FactoryDiscovery::findStreamFactory();
        } catch (DiscoveryNotFoundException $e) {
            throw new NexusException(
                'nexus: no PSR-17 HTTP factory is installed for the aws_iam provider',
                0,
                $e,
            );
        }

        return new self(
            \Closure::fromCallable($provider),
            $region,
            $serverId,
            $resolvedRequestFactory,
            $resolvedStreamFactory,
        );
    }

    /** IMDS endpoints for the EC2 region fallback (IMDSv2, token-authenticated). */
    private const IMDS_TOKEN_URL = 'http://169.254.169.254/latest/api/token';
    private const IMDS_REGION_URL = 'http://169.254.169.254/latest/meta-data/placement/region';

    /**
     * Resolve the AWS region from the standard environment chain, then the EC2
     * IMDS fallback. Returns an empty string when nothing yields a region.
     *
     * Unlike the AWS SDK for Go, aws/aws-sdk-php does not resolve the region
     * from IMDS itself, so we query it directly. Plain EC2 - a primary aws_iam
     * use case - does not export AWS_REGION, unlike ECS/Lambda.
     */
    private static function resolveRegion(MetadataClient $metadata): string
    {
        $env = getenv('AWS_REGION');
        if (is_string($env) && trim($env) !== '') {
            return trim($env);
        }
        $env = getenv('AWS_DEFAULT_REGION');
        if (is_string($env) && trim($env) !== '') {
            return trim($env);
        }

        return self::fetchImdsRegion($metadata);
    }

    /**
     * Best-effort EC2 IMDSv2 region lookup. Any failure (not on EC2, IMDS
     * disabled, timeout) yields an empty string and the caller then errors with
     * actionable guidance. The metadata client is hardened: short timeout, no
     * redirects, no system/environment proxy, bounded read.
     */
    private static function fetchImdsRegion(MetadataClient $metadata): string
    {
        try {
            // IMDSv2: obtain a short-lived session token first.
            [$tokenStatus, $tokenBody] = $metadata->request(
                'PUT',
                self::IMDS_TOKEN_URL,
                ['X-aws-ec2-metadata-token-ttl-seconds' => '60'],
                1,
            );
            if ($tokenStatus !== 200) {
                return '';
            }
            $token = trim($tokenBody);
            if ($token === '') {
                return '';
            }

            [$regionStatus, $regionBody] = $metadata->request(
                'GET',
                self::IMDS_REGION_URL,
                ['X-aws-ec2-metadata-token' => $token],
                1,
            );
            if ($regionStatus !== 200) {
                return '';
            }

            return trim($regionBody);
        } catch (\Throwable) {
            return '';
        }
    }

    /**
     * Retrieve the current AWS credentials, SigV4-sign a GetCallerIdentity
     * request bound to the Nexus server-id, and return the token-exchange body
     * as a structure. The request is never sent to AWS from here - Nexus
     * replays it.
     *
     * An array rather than a JSON string: the SDK encodes the body itself, so a
     * provider cannot hand it something that is not valid JSON, and the enum
     * case below serialises to its wire value without a mapping table.
     *
     * @return array{provider: WifProvider, aws_sts_request: array{headers: array<string, string>, body: string}}
     *
     * @throws NexusException on credential resolution or signing failure.
     */
    public function payload(): array
    {
        try {
            // The AWS credential chain is promise-based; resolving it here is
            // what produces a fresh X-Amz-Date on every session refresh.
            $resolved = ($this->credentialsProvider)()->wait();
            if (!$resolved instanceof CredentialsInterface) {
                throw new NexusException('nexus: the AWS credential chain resolved to an unexpected type');
            }
            $creds = $resolved;
        } catch (\Throwable $e) {
            // Never surface credential material or raw AWS SDK error text.
            throw new NexusException('nexus: resolving AWS credentials for aws_iam failed', 0, $e);
        }

        $host = "sts.{$this->region}.amazonaws.com";

        // The server-id header is set BEFORE signing so it becomes part of the
        // SigV4 signature - a captured request cannot be replayed against a
        // different Nexus deployment. Nexus verifies it matches its own host.
        $request = $this->requestFactory
            ->createRequest('POST', "https://{$host}/")
            ->withHeader('Host', $host)
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withHeader(self::SERVER_ID_HEADER, $this->serverId)
            ->withBody($this->streamFactory->createStream(self::STS_BODY));

        try {
            $signer = new SignatureV4('sts', $this->region);
            $signed = $signer->signRequest($request, $creds);
        } catch (\Throwable $e) {
            throw new NexusException('nexus: signing the aws_iam STS request failed', 0, $e);
        }

        // Flatten every header the signer produced (Authorization, X-Amz-Date,
        // and X-Amz-Security-Token for temporary credentials) plus the Host and
        // the signed server-id header. The backend replays every header sent
        // and matches header names case-insensitively.
        $headers = [];
        foreach ($signed->getHeaders() as $name => $_values) {
            $headers[$name] = $signed->getHeaderLine($name);
        }
        // PSR-7 keeps Host on the request URI; guarantee it is in the map even
        // if the signer normalised it away.
        $headers['Host'] = $host;

        // Header names are never numeric, so the keys stay string-typed.
        /** @var array<string, string> $headers */
        return [
            'provider' => WifProvider::AWS_IAM,
            'aws_sts_request' => [
                'headers' => $headers,
                'body' => self::STS_BODY,
            ],
        ];
    }
}
