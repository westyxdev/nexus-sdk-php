<?php

declare(strict_types=1);

namespace WestyxNexus\Http;

use GuzzleHttp\Client as GuzzleClient;
use Http\Discovery\Exception\NotFoundException as DiscoveryNotFoundException;
use Http\Discovery\Psr17FactoryDiscovery;
use Http\Discovery\Psr18ClientDiscovery;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Support\SdkVersion;

/**
 * The SDK's HTTP surface, expressed against PSR-18 and PSR-17.
 */
final class Transport
{
    private const DEFAULT_TIMEOUT_SECONDS = 30;
    private const DEFAULT_CONNECT_TIMEOUT_SECONDS = 10;

    /** @var \WeakMap<self, ClientInterface> not a property, so var_export finds nothing */
    private static \WeakMap $clients;

    private readonly string $baseUrl;

    public function __construct(
        ClientInterface $client,
        private readonly RequestFactoryInterface $requestFactory,
        private readonly StreamFactoryInterface $streamFactory,
        string $baseUrl,
    ) {
        self::$clients ??= new \WeakMap();
        self::$clients[$this] = $client;

        // A configured base URL may or may not carry a trailing slash; joining
        // it to an absolute path must not produce "//v1/sync".
        $this->baseUrl = rtrim($baseUrl, '/');
    }

    public function __clone(): void
    {
        throw new \LogicException('nexus: Transport cannot be cloned');
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        return ['baseUrl' => $this->baseUrl];
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('nexus: Transport cannot be unserialized');
    }

    /**
     * Build a transport from whatever the consumer supplied, falling back to
     * discovery for each part independently. Auto-discovered clients are
     * hardened to disable redirects and enforce finite timeouts.
     *
     * @throws NexusException when no PSR-18 client or PSR-17 factory can be found
     */
    public static function discover(
        string $baseUrl,
        ?ClientInterface $client = null,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
        #[\SensitiveParameter]
        ?string $proxyUrl = null,
        ?string $caFile = null,
    ): self {
        $discoveredClient = $client === null;

        try {
            $client ??= Psr18ClientDiscovery::find();
            $requestFactory ??= Psr17FactoryDiscovery::findRequestFactory();
            $streamFactory ??= Psr17FactoryDiscovery::findStreamFactory();
        } catch (DiscoveryNotFoundException $e) {
            throw new NexusException(
                'nexus: no PSR-18 HTTP client or PSR-17 factory is installed. Install one '
                . '(for example: composer require guzzlehttp/guzzle) or pass your own to '
                . 'NexusClient::create().',
                0,
                $e,
            );
        }

        if (!$discoveredClient && ($proxyUrl !== null || $caFile !== null)) {
            throw new \InvalidArgumentException(
                'nexus: cannot inject a custom PSR-18 client when closed-network proxy or custom Root CA is active',
            );
        }

        if ($discoveredClient) {
            $client = self::hardenDiscoveredClient($client, $proxyUrl, $caFile);
        }

        return new self($client, $requestFactory, $streamFactory, $baseUrl);
    }

    /**
     * Disable redirects and apply finite timeouts on auto-discovered clients so
     * zero-config consumers do not replay credentials across 3xx redirects or
     * hang indefinitely on stalled connections. When closed-network proxy or
     * custom CA settings are active, unsupported clients fail closed.
     */
    private static function hardenDiscoveredClient(
        ClientInterface $client,
        #[\SensitiveParameter]
        ?string $proxyUrl = null,
        ?string $caFile = null,
    ): ClientInterface {
        $className = \get_class($client);
        $symfony = self::hardenSymfonyClient($client, $className, $proxyUrl, $caFile);
        if ($symfony !== null) {
            return $symfony;
        }

        if ($client instanceof GuzzleClient) {
            return self::hardenGuzzleClient($proxyUrl, $caFile);
        }

        if ($proxyUrl !== null || $caFile !== null) {
            throw new \InvalidArgumentException(
                'nexus: discovered PSR-18 client ' . $className
                . ' does not support closed-network proxy or custom Root CA configuration; '
                . 'install guzzlehttp/guzzle or symfony/http-client',
            );
        }

        return $client;
    }

    private static function hardenSymfonyClient(
        ClientInterface $client,
        string $className,
        #[\SensitiveParameter]
        ?string $proxyUrl,
        ?string $caFile,
    ): ?ClientInterface {
        if (
            !str_starts_with($className, 'Symfony\\Component\\HttpClient\\')
            || !str_ends_with($className, '\\Psr18Client')
            || !method_exists($client, 'withOptions')
        ) {
            return null;
        }

        $options = [
            'max_redirects' => 0,
            'timeout' => self::DEFAULT_TIMEOUT_SECONDS,
        ];
        if ($proxyUrl !== null) {
            $options['proxy'] = $proxyUrl;
            $options['no_proxy'] = '';
        }
        if ($caFile !== null) {
            $options['cafile'] = $caFile;
        }

        /** @var callable(array<string, mixed>): mixed $withOptions */
        $withOptions = [$client, 'withOptions'];
        $hardened = $withOptions($options);

        return $hardened instanceof ClientInterface ? $hardened : null;
    }

    private static function hardenGuzzleClient(
        #[\SensitiveParameter]
        ?string $proxyUrl,
        ?string $caFile,
    ): GuzzleClient {
        $options = [
            'allow_redirects' => false,
            'timeout' => self::DEFAULT_TIMEOUT_SECONDS,
            'connect_timeout' => self::DEFAULT_CONNECT_TIMEOUT_SECONDS,
        ];
        if ($proxyUrl !== null) {
            $options['proxy'] = $proxyUrl;
            if (\defined('CURLOPT_NOPROXY')) {
                $options['curl'] = [CURLOPT_NOPROXY => ''];
            }
        }
        if ($caFile !== null) {
            $options['verify'] = $caFile;
        }

        return new GuzzleClient($options);
    }

    /** The normalised base URL, without a trailing slash. */
    public function baseUrl(): string
    {
        return $this->baseUrl;
    }

    /**
     * Send a request built from the SDK's own parts.
     *
     * @param array<string, string> $headers
     *
     * @throws NexusException when the transport itself fails; an HTTP error
     *                        status is returned as a response, per PSR-18
     */
    public function send(
        string $method,
        string $path,
        #[\SensitiveParameter]
        array $headers,
        #[\SensitiveParameter]
        ?string $body,
        string $operation,
    ): ResponseInterface {
        $request = $this->requestFactory->createRequest($method, $this->baseUrl . $path);
        $hasSdkHeader = false;
        foreach ($headers as $name => $value) {
            if (strtolower($name) === 'x-nexus-sdk') {
                $hasSdkHeader = true;
            }
            $request = $request->withHeader($name, $value);
        }
        if (!$hasSdkHeader) {
            $request = $request->withHeader('X-Nexus-SDK', SdkVersion::headerValue());
        }
        if ($body !== null) {
            $request = $request->withBody($this->streamFactory->createStream($body));
        }

        try {
            return self::$clients[$this]->sendRequest($request);
        } catch (ClientExceptionInterface $e) {
            // Network-level failure: no response exists. The message never
            // carries request details, which include credentials.
            throw new NexusException("nexus: {$operation} request failed", 0, $e);
        }
    }
}
