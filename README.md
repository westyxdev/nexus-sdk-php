# westyx/nexus - PHP SDK

Official PHP SDK for the [Westyx Nexus](https://westyx.dev) secrets, configs and feature flags
platform. Reads are served from an in-memory snapshot refreshed on a TTL; a long-running worker can
follow the live stream instead. Built on PSR-18 and PSR-17, so it uses the HTTP client your project
already has. A Laravel service provider and an OpenFeature provider ship inside the package.

**Documentation: [docs.westyx.dev/sdks/php](https://docs.westyx.dev/sdks/php)** - start with
[Installation](https://docs.westyx.dev/sdks/php/installation).

## Package

`westyx/nexus` on [Packagist](https://packagist.org/packages/westyx/nexus). PHP 8.3 or newer;
every release is tested on 8.3, 8.4, 8.5 and 8.6. Latest release: **v0.22.1** - see the
[version history](https://docs.westyx.dev/sdks/php/version-history).

## Install

```bash
composer require westyx/nexus
```

You also need a PSR-18 HTTP client. Most projects already have one; if yours does not:

```bash
composer require 'guzzlehttp/guzzle:^7.15.1'    # or
composer require symfony/http-client nyholm/psr7
```

When using auto-discovery, the SDK automatically disables redirects and enforces finite timeouts on
Guzzle and Symfony HttpClient. If you pass your own PSR-18 client instance, configure it with
redirects disabled so credentials are never replayed to a redirect target.

## Closed-network proxy (`wxnet`) and custom Root CA

For Self-Hosted / BYOC Nexus deployments reachable only via `wxnet-sidecar` (or an internal HTTP/1.1
`CONNECT` proxy) and/or signed by a private Root CA:

| Environment variable | Config option | Default | Notes |
| --- | --- | --- | --- |
| `WESTYX_CLOSED_NETWORK` | `closedNetwork` (`?bool`) | `false` | Routes Nexus HTTP + SSE via `http://127.0.0.1:<proxyPort>` when no `proxyUrl` resolves. |
| `WESTYX_PROXY_PORT` | `proxyPort` (`?int`) | `24790` | Loopback proxy port (`1..65535`; validated even when proxy mode is disabled). |
| `WESTYX_PROXY_URL` | `proxyUrl` (`?string`) | unset | Full `http://` proxy URL (no userinfo, path, query, or fragment). Implicitly enables proxy mode. |
| `WESTYX_CA_CERT` | `caCertFile` (`?string`) | unset | PEM Root CA file augmenting the default system CA bundle (requires `ext-posix` and `ext-openssl`). |

Proxy and custom CA settings apply exclusively to Nexus API, SSE, and token-exchange clients (never
cloud WIF metadata/IMDS or Azure Entra token fetchers), require an `https://` Nexus `baseUrl` in
proxy mode, disable ambient `NO_PROXY` when a Nexus proxy is active, and fail closed if a custom
PSR-18 `ClientInterface` or `SseTransport` is injected alongside an active proxy or `caCertFile`.

## Quick start

```php
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;

$client = NexusClient::create(new NexusConfig(
    baseUrl: 'https://blue-ocean-a5rx7.westyx.dev',
    apiKey:  (string) getenv('NEXUS_API_KEY'),
));

$host    = $client->getConfig('db_host');
$pass    = $client->getSecret('db_password');
$enabled = $client->getFlag('new-feature', false);
```

`create` performs the first sync and throws if it fails. In Laravel, installing the package is the
whole setup: `app('nexus')` and constructor injection of `NexusClient` both work.

## Development

```bash
composer install
vendor/bin/phpunit                                   # tests
vendor/bin/phpstan analyse --memory-limit=1G         # static analysis, level 10
vendor/bin/php-cs-fixer fix --dry-run --diff         # code style
```

## License

MIT
