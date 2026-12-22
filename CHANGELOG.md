# Changelog

## [Unreleased]

### Added

- **Closed-network HTTP/1.1 `CONNECT` proxy (`wxnet`) and custom Root CA support:** added `closedNetwork` (`WESTYX_CLOSED_NETWORK`), `proxyPort` (`WESTYX_PROXY_PORT`, default `24790`), `proxyUrl` (`WESTYX_PROXY_URL`), and `caCertFile` (`WESTYX_CA_CERT`) to `NexusConfig`, `config/nexus.php`, and `NexusServiceProvider` with strict ADR 0010 per-field precedence.
- **Custom Root CA augmentation (`CaBundleBuilder`):** merges the default system CA bundle with `caCertFile` into a verified content-hashed `0600` file inside a per-UID `0700` directory (`sys_get_temp_dir() . '/westyx-nexus-ca-' . posix_geteuid()`), failing closed on symlinks, ownership/mode mismatches, content hash tampering, missing system CA bundle, or missing `ext-posix` (listed in `composer.json` `suggest`).
- **Dual HTTP stack wiring:** routes auto-discovered Guzzle (`'proxy'`, `'curl' => [CURLOPT_NOPROXY => '']`, `'verify'`), auto-discovered Symfony `Psr18Client` (`'proxy'`, `'no_proxy' => ''`, `'cafile'`), and `CurlSseTransport` (`CURLOPT_PROXY`, `CURLOPT_NOPROXY => ''`, `CURLOPT_HTTPPROXYTUNNEL => true`, `CURLOPT_SUPPRESS_CONNECT_HEADERS => true`, `CURLOPT_CAINFO`) while keeping `MetadataClient` and `AzureEntraTokenClient` isolated.

### Changed

- **Fail-closed guard for injected clients:** passing a custom PSR-18 `ClientInterface` or `SseTransport` (or auto-discovering an unsupported PSR-18 client) alongside an active resolved proxy or `caCertFile` now throws `\InvalidArgumentException`. Note that `westyx dev run` injects `WESTYX_CLOSED_NETWORK=true`, which fails fast on apps injecting a custom HTTP client or `SseTransport`.

### Security & Hardening

- **Proxy URL validation and redaction:** enforces `http://` only with a non-empty host, rejects userinfo, paths (other than `/`), query strings, fragments, backslashes, and control characters, stores `proxyUrl` in a static `WeakMap`, and never echoes raw userinfo in exception messages, traces, `__debugInfo()`, `print_r()`, `serialize()`, or `var_export()`.
- **HTTPS endpoint invariant:** proxy mode requires an `https://` `baseUrl` and rejects non-`https://` endpoints (including loopback `http://`).

## [0.22.1] - 2026-12-06

### Fixed

- **WIF `auto` detection order:** check `$AWS_WEB_IDENTITY_TOKEN_FILE` and `$AZURE_FEDERATED_TOKEN_FILE` before `/var/run/secrets/kubernetes.io/serviceaccount/token`, so EKS IRSA and AKS Workload Identity pods using `WifProvider::AUTO` select `aws` or `azure` (including Entra ID `client_assertion` exchange when `WifConfig::$audience` is `api://<client-id>`) instead of the mounted Kubernetes ServiceAccount token.

### Changed

- **Upgrade note (`WifProvider::AUTO` on EKS IRSA / AKS pods):** pods that mount both the default Kubernetes ServiceAccount token and `$AWS_WEB_IDENTITY_TOKEN_FILE` or `$AZURE_FEDERATED_TOKEN_FILE` now send the cloud-projected token (or Entra ID access token when `WifConfig::$audience` is `api://...`) instead of the ServiceAccount token. Deployments relying on a `kubernetes` trust policy matched to the ServiceAccount token should either update the trust policy or set `provider: WifProvider::KUBERNETES` explicitly.

## [0.22.0] - 2026-12-05

### Added

- **Azure AKS Workload Identity Entra ID `client_assertion` exchange:** when `AZURE_FEDERATED_TOKEN_FILE` is set and `WifConfig::$audience` starts with `api://`, `WifProvider::AZURE` (including when selected via `WifProvider::AUTO`) now exchanges the projected federated JWT at `${AZURE_AUTHORITY_HOST}/${AZURE_TENANT_ID}/oauth2/v2.0/token` for an Entra ID access token scoped to `<audience>/.default`. Without an `api://` audience, the projected token file continues to be sent directly for backward compatibility.

### Security & Hardening

- **Entra ID token exchange validation and transport hardening:** strictly validates `audience`, `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_AUTHORITY_HOST` (HTTPS-only in production, no userinfo/query/fragment/path), and the projected OIDC token; refuses HTTP 3xx redirects so `client_assertion` is never forwarded; disables cookies; enforces a 10 s timeout and 64 KiB response cap across both `ext-curl` and pure-PHP stream transports; and redacts `client_assertion`, `access_token`, and Entra error bodies from all thrown exceptions.

## [0.21.1] - 2026-11-30

### Changed

- Repository moved to `https://github.com/westyxdev/nexus-sdk-php` and updated fallback SDK version metadata.

## [0.20.0] - 2026-11-27

### Added

- **`X-Nexus-SDK` telemetry header:** every HTTP request and SSE handshake sends `X-Nexus-SDK: php/<semver>`.
- **HTTP 410 `tenant_deleted`:** adds `NexusTenantDeletedException` (fail-closed in `cacheOrSync()`, terminal in `connectStream()` and `pollDuring()`).
- **PHP 8.6 support:** CI matrix and `--prefer-lowest` floor verification now cover PHP 8.3, 8.4, 8.5, and 8.6.

### Security & Hardening

- **Exception trace and `var_export()` redaction:** added `#[\SensitiveParameter]` across transport, SSE, JSON, cache, metadata, and file-secret boundaries; moved `WifCredential` payloads and tokens into static `WeakMap`s; guarded `WeakMap`-backed holders against `clone` and `unserialize`.
- **Atomic file-type secrets (`SecretFileStore`):** removed process-global `umask()` mutation; files are staged inside the private `0700` directory with `fopen('xb')`, `chmod(0600)`, full-length `fwrite()`/`fflush()`, and atomic `rename()`; filenames use per-store keyed HMACs and shutdown cleanup removes dotfiles too.
- **URL, API key, and client discovery hardening:** strict RFC 3986 URL validation rejects backslashes, embedded userinfo, queries, fragments, and control characters; auto-discovered Symfony `Psr18Client` and Guzzle clients disable redirects and enforce finite timeouts; Laravel `NexusServiceProvider` validates `WifCredentialSource` before container instantiation and rejects invalid non-integer config values by name.
- **WIF and IMDS hardening:** rejected stream wrappers (`://`) and NUL bytes with bounded reads on token and developer-credential files; enforced strict `api://<client-id>` audience on Azure IMDS; verified `Metadata-Flavor: Google` on GCP probes; replaced the non-curl PSR-18 metadata fallback with a bounded `stream_context_create` transport with redirects and proxy disabled; validated `aws_iam` region strictly and sanitized AWS SDK errors; propagated 423/403 immediately on refresh and invalidated cached WIF sessions on HTTP 401.
- **SSE and refresh resilience:** clamped quarantine and `Retry-After` delays to 3600s (with RFC 9110 HTTP-date support); bounded and aborted oversized non-200 SSE responses; filtered proxy `CONNECT 200` status lines; rejected CRLF headers; aligned SSE line framing with WHATWG EventSource; halted SSE/polling storms on terminal 404/410/session/token-source errors; added `cacheOrSync()` backoff holds and cleared stale ETags when omitted.
- **OpenFeature `TargetingMemo` and provider:** keyed memo entries by `(targetingKey, attributes)` with O(1) FIFO eviction; guarded `resolveIntegerValue()` against float-to-int overflow; rejected `NAN`/`INF` options; invalidated memo and holds on snapshot updates and propagated fail-closed auth/billing/session/410 errors.
- **Wire contract & PHP 8.3-8.6 idioms:** aligned `/v1/sync` config reads with native JSON values without double-decoding; encoded empty `evaluateAb()` attributes as `{}` and normalized keys; narrowed 403 add-on classification to `ab_testing_addon_not_active`; enforced strict `is_bool()` on flags; switched internal TTL/hold clocks to monotonic `hrtime(true)`; enabled `JSON_BIGINT_AS_STRING`, `SORT_STRING` in `AttributeValidator`, and fail-fast `BodyReader` sizing.
- **CI & supply chain:** SHA-384-verified Composer installation, `security:composer-audit` publish gate, pinned `pcov-1.0.12`, and raised `guzzlehttp/guzzle` dev floor to `^7.15.1` (`guzzlehttp/promises` `^2.6.2`).

## [0.19.1] - 2026-11-19

- **OpenFeature `423 service_locked` hold:** uses a timed suppression window (default 5 minutes) matching `environment_disabled`, so `evaluateAb` recovers automatically once the lockdown is lifted.
- **Frontend service-kind guard:** adds `NexusServiceKindMismatchException` and enforces `service_kind === 'frontend'` in secret operations.

## [0.19.0] - 2026-11-19

- **HTTP 423 `service_locked`:** adds `NexusServiceLockedException`; `connectStream()` exits immediately on `423` and background sync retries halt until an explicit `sync()` succeeds.
- **OpenFeature provider:** suppresses repeated `evaluateAb` requests while the service is locked down, serving the cached snapshot as `STALE`.
- **`evaluateAb` error propagation:** propagates `NexusEnvironmentDisabledException` and `NexusServiceLockedException` to client-level state.

## v0.18.0 - 2026-11-12

### Added

- `NexusEnvironmentDisabledException` (`CODE = 'environment_disabled'`): the API's
  `403 {"error":"environment_disabled"}`, on every request, the stream and the token exchange. The
  cached snapshot keeps serving; the background refresh, the polling fallback and the stream wait five
  minutes between attempts, one warning is logged, and the first successful sync clears it. The
  OpenFeature provider serves the snapshot as `STALE` and stops calling evaluate-ab for its
  `addonSuppression` window.
- `NexusApiException` with `$operation`, `$status` (also `getCode()`) and `$errorCode`: every status no
  narrower exception describes, including a refused token exchange. The message never carries the
  response body; a code that is not a plain identifier is not echoed.
- `NexusClient::syncErrors()` and `SyncError`: what the last sync reported it did not deliver. Each new
  omission is logged once as a warning; `NexusConfig::$logSyncErrors = false` (Laravel:
  `nexus.log_sync_errors` / `NEXUS_LOG_SYNC_ERRORS`) keeps the list without the log lines.
- The startup summary: `nexus: client ready` carries the names of the configs, secrets and flags the
  first sync delivered, never a value. A client with no logger writes it to stderr when
  `WESTYX_NEXUS_LOG_STARTUP=1` (`error_log()` outside the CLI).

### Changed

- A WIF refresh that fails while the session is still valid keeps the session and logs a warning
  instead of failing the request. An `auth_expiring` event whose refresh fails no longer ends the
  stream connection.
- A stream connection that stayed up for 30 seconds restarts the error count and the backoff however
  it ended; one that ends sooner, or delivers nothing, counts as an error.
- `evaluateAb()` throws `NexusAbAddonNotAvailableException` only for a 403 that is not
  `environment_disabled`.
- Secret key names appear in log output (the startup summary, the omission warnings); secret values
  never do.
- `psr/http-factory` floor raised to `^1.1`: `1.0.x` declares implicitly nullable parameters, which
  PHP 8.4 and later report as deprecations on every load.
- CI runs on patch-pinned images (`php:8.3.36-cli`, `8.4.27`, `8.5.12`, `alpine:3.24.4`).

### Fixed

- `var_export()` of a WIF client no longer renders the session token; it is held outside the
  object's property table like the API key and the snapshot.
- `getKeyType()` returns what the server reports (`sk`, `pk` or `wif`); the documentation said `''`
  for a WIF client.

## v0.17.0 - 2026-09-30

### Added

- `NexusConfig`'s `baseUrl` defaults to `''`; an empty value is read from `WESTYX_SERVICE_ENDPOINT`, and
  `$config->baseUrl` holds the resolved endpoint. `NexusConfig::SERVICE_ENDPOINT_ENV` names the variable.
- Laravel: with no `nexus.api_key` and `nexus.wif.enabled` unset, the provider enables WIF.

### Changed

- Laravel: `nexus.wif.enabled` defaults to unset (`env('NEXUS_WIF_ENABLED')`) instead of `false`; a
  non-boolean value is rejected naming the option. A published `config/nexus.php` keeps its own
  `(bool) env(..., false)` line and with it WIF off by default.
- Laravel: an empty `nexus.base_url` is passed through to `NexusConfig` rather than rejected by the
  provider.
- A `baseUrl` with a scheme but no host (`https:svc.westyx.dev`) is rejected.

## v0.16.0 - 2026-08-29

### Fixed

- **Seven declared dependency floors did not actually build on PHP 8.5.** `illuminate/support`,
  `illuminate/collections` and `illuminate/contracts` resolved to versions carrying implicit-nullable
  parameters PHP 8.5 rejects (raised `^11.0` to `^11.3`); `myclabs/php-enum` 1.8.0 lacked
  `#[ReturnTypeWillChange]` on `jsonSerialize()` (raised to `^1.8.1`); `vlucas/phpdotenv` 5.6.0 had the
  same nullable-parameter issue (raised to `^5.6.1`). A permanent `verify:floor` CI leg
  (`composer update --prefer-lowest --prefer-stable` on PHP 8.5) now runs every pipeline.
- **`open-feature/sdk` below `2.1` silently reported every provider's name as `AbstractProvider`.**
  `AbstractProvider::getMetadata()` read `self::$NAME` instead of `static::$NAME`, so a subclass's own
  name (`Nexus`, for `NexusProvider`) was never used. Floor raised to `^2.1`, where the upstream fix
  landed.
- **`aws/aws-sdk-php` below `3.386` excluded `Content-Type` from the SigV4-signed header set.** The
  upstream signer moved `Content-Type` and `X-Amz-User-Agent` out of the general header exclusion list
  and into a presign-only deny list at `3.386`; floor raised to match, so the signed request built for
  `aws_iam` carries the same header set on every supported version.

## v0.15.0 - 2026-08-29

### Security

- **`var_export()` no longer prints the API key or a cached secret, on the config, the cache, or a live
  client.** `NexusConfig`'s API key, `Cache`'s synced secrets, and the PSR-18 client held by `Transport`
  and `MetadataClient` are held outside the object's property table (a private static `WeakMap` keyed by
  instance), which closes the one channel `__debugInfo()`/`__serialize()` cannot reach: `var_export()`
  has no override hook and dumps every declared property regardless of visibility. `var_dump`,
  `print_r`, `json_encode` and `serialize` were already redacted and are unaffected.

## v0.14.0 - 2026-08-23

An audit round: two behaviour fixes and a lift of the static-analysis, testing and packaging
baselines. No breaking changes.

### Fixed

- **`aws_iam` signs a non-default port into `X-Nexus-Server-ID`.** The signed server-id now carries
  the port whenever it is not the scheme's default, matching the host the backend validates against,
  so `aws_iam` authenticates against a deployment reached at a non-default port such as
  `https://host:8443`. On the scheme's default port the signed value is unchanged.
- **A throwing PSR-3 logger no longer breaks an operation.** Diagnostic writes are contained, so a
  logger whose sink has failed degrades logging alone rather than failing the config, secret or WIF
  operation it was reporting on.

### Security

- **A `3xx` received on the request path is refused, not followed.** The SDK's requests carry the API
  key and a Nexus endpoint never redirects, so a redirect-following PSR-18 client would replay the key
  to a server-chosen host. Configure the client you pass (or the one discovery finds) to not follow
  redirects: Guzzle's PSR-18 client already does not; build Symfony HttpClient as
  `new Psr18Client(HttpClient::create(['max_redirects' => 0]))`.

### Changed

- **PHPStan raised to level 10** (from 8), the strictest level the tool offers.
- **PHPUnit upgraded to 12** (from 10, which is end-of-life).
- **Code coverage (PCOV) and a SonarQube analysis job** now run on `main`.
- **`NexusConfig::$sseReconnectCooldown` is `readonly`,** consistent with every other configuration
  property; it was only ever set at construction.

### Packaging

- **An `MIT` `LICENSE` file** is now included in the repository and the package.
- **The published package is limited to `src/` and the Laravel `config/`.** The test suite and the
  development tooling are stripped from the dist via `.gitattributes` `export-ignore`.

## v0.13.0 - 2026-08-10

The WIF provider becomes a type, the credential extension point becomes an interface, and the
`developer` provider arrives. Several long-standing gaps close as a consequence rather than by
being patched one at a time.

### Breaking changes

- **`WifProvider` is a backed enum, not a class of string constants.** The case names are unchanged,
  so `WifProvider::AWS_IAM` reads exactly as before and only its type moves. A `WifConfig` built with
  a string no longer compiles: pass the case. Parse an untrusted string with
  `WifProvider::fromWire($raw)`, which normalises case and whitespace and names the accepted set when
  it fails.
- **`WifConfig::$tokenSource` is replaced by `$credentialSource`**, typed `?WifCredentialSource`. A
  closure returning a string cannot express a credential that is not a bearer token, which is why
  `aws_iam` had to be special-cased inside the SDK. Migrate with
  `CallableWifCredentialSource::oidc(fn () => $token)`, or implement the interface - only a class
  survives `php artisan config:cache` and is resolvable from the container.
- **A configured credential source is the sole resolver.** No provider is detected and no provider
  branch runs behind it, so overriding resolution no longer requires `aws/aws-sdk-php` to be
  installed in order to select `aws_iam`.
- **`WifProvider::getToken(string $provider)` and `WifProvider::detect(?MetadataClient)` are gone.**
  Their replacements are instance methods taking a `WifContext`: `$provider->fetchToken($ctx)`,
  `$provider->resolve($ctx)` and `WifProvider::detect($ctx)`.
- **`AwsIamExchange::buildPayload(): string` is now `payload(): array`.** The SDK encodes the body, so
  an extension cannot hand it something that is not valid JSON.
- **`NexusConfig::$apiKey` is no longer a public property**; read it with `$config->apiKey()`. A
  promoted `public readonly` property is what put the key in `json_encode($config)` output, and no
  dump hook reaches `json_encode`. If your logs may have captured a key that way, rotate it.

### Added

- **The `developer` provider.** A session `westyx dev setup` already issued is used as the
  `Authorization: Bearer` value directly - there is no token exchange on that path, because the CLI
  performed it. Read from `dev-credentials.json` under the OS config directory, or from
  `$WESTYX_DEV_TOKEN`, which overrides the file. Auto-detection probes it **last**, behind every
  cloud provider, so a workload's own credential always wins on a real cloud host. An absent,
  expired, or too-soon-to-expire credential raises `NexusDeveloperCredentialsException` naming the
  service and the command that renews it. The source is re-consulted on every refresh, so re-running
  `westyx dev setup` in another terminal repairs a running process.
- **The Azure IMDS path.** An Azure VM or App Service workload with no projected token file can now
  authenticate: `azure` falls back from `$AZURE_FEDERATED_TOKEN_FILE` to the IMDS managed-identity
  endpoint, and auto-detection probes it after the GCP probe. It needs
  `WifConfig::$audience` set to your app registration's Application ID URI (`api://<client-id>`);
  Azure AD rejects the generic default, so the SDK refuses to send it.
- **`WifConfig::$audience`**, also used by the GCP path, where an empty value means the Nexus default.
- **`WifCredential`** - the two-shaped result of a resolution: an exchange payload, or a session that
  needs no exchange.
- **`WifConfig::fromArray()`**, which the Laravel service provider now uses, so an unknown provider in
  `NEXUS_WIF_PROVIDER` is refused while the configuration is read rather than on the first Nexus
  access. New config keys: `nexus.wif.audience` and `nexus.wif.credential_source`.

### Fixed

- **A token source no longer hides an invalid provider.** `buildExchangeBody()` only validated the
  provider on the branch a token source skipped, so a bogus provider plus a token source authenticated
  silently. The type makes the combination unrepresentable.
- **`aws_iam` no longer reports itself as an unknown provider.** The value is wire-legal; asking it for
  an OIDC token now answers with what to call instead.
- **Auto-detection with nothing to detect raises instead of returning an empty provider name**, listing
  what was probed.
- **A failing refresh no longer discards its cause.** `applyAuth()` replaced any non-session throwable
  with a fixed message, which would have swallowed the developer provider's actionable text on every
  request.
- **A client no longer prints its credentials.** `var_dump`, `print_r`, `json_encode` and `serialize`
  on a client or its configuration rendered the API key, and a client rendered every cached secret
  value as well. `__debugInfo()` and `__serialize()` now supply a redacted view, and
  `#[\SensitiveParameter]` keeps a secret out of an exception trace - which matters because
  `zend.exception_ignore_args` is `0` whenever no `php.ini` is present, the state of the official
  images. **`var_export()` cannot be overridden in PHP and still renders the object's state.** If your
  logs may have captured a key or a secret through any of these, rotate it.

## Migrating to v0.13.0

| Was | Now |
|---|---|
| `new WifConfig(provider: 'kubernetes')` | `new WifConfig(provider: WifProvider::KUBERNETES)` |
| `new WifConfig(tokenSource: fn () => $jwt)` | `new WifConfig(credentialSource: CallableWifCredentialSource::oidc(fn () => $jwt))` |
| `WifProvider::getToken('gcp')` | `WifProvider::GCP->fetchToken($context)` |
| `WifProvider::detect()` | `WifProvider::detect($context)` |
| `$exchange->buildPayload()` (JSON string) | `$exchange->payload()` (array) |
| `$config->apiKey` | `$config->apiKey()` |

A provider string arriving from configuration keeps working: `WifConfig::fromArray()` and
`WifProvider::fromWire()` accept it, and the Laravel service provider uses the former, so
`NEXUS_WIF_PROVIDER=gcp` needs no change.

## v0.12.0 - 2026-08-03

### Breaking changes

- **The OpenFeature provider moved into this package.** It is now `WestyxNexus\OpenFeature\NexusProvider`, installed with `composer require westyx/nexus open-feature/sdk`. The former `westyx/nexus-openfeature` sub-package and its `Westyx\NexusOpenFeature` namespace are gone. A Composer package must be at the root of its own git repository, so that sub-package could not be published from this repository by either the GitLab Composer registry or Packagist; it had no installable release, so no version of it can be in use. Update the import if you vendored the file directly.
- **`resolveIntegerValue()` and `resolveFloatValue()` no longer coerce.** A value that is not of the requested type now resolves as `TYPE_MISMATCH` with your default, where the string `"8080"` previously became the integer `8080` and `2.9` became `2`. A whole-numbered float still resolves as an integer, because JSON has one number type. If you relied on the coercion, the config's type is what to change.
- **`evaluateAb()` rejects a non-string attribute value** with `InvalidArgumentException`, naming the attribute and the type, before the request is sent. The endpoint always answered these with a 400, so no working call changes; a `null` value is now dropped as unset rather than sent.
- **The `evaluateAb()` 403 raises `NexusAbAddonNotAvailableException`** instead of `NexusException` with a message. It is a subclass, so an existing `catch (NexusException)` still catches it.
- **The OpenFeature provider reports `FLAG_NOT_FOUND` for an unknown boolean flag** instead of resolving your default with reason `STATIC`. Code switching on the reason sees the new value for a flag key the snapshot does not define - most often a typo.

### Added

- **Per-user targeting in the OpenFeature provider.** A boolean evaluation whose `EvaluationContext` carries a targeting key is evaluated for that identity through the AB Testing add-on and reports `TARGETING_MATCH`. One request covers every flag in the snapshot, chunked at the endpoint's 200-key limit, and the results are memoised per identity, so twenty flag evaluations for one user cost one call. `CACHED` marks a memoised result, `STALE` a failed request served from the snapshot, and `STATIC` both an evaluation with no identity and a project without the add-on - where the provider also stops calling for five minutes, a throttle that expires on its own rather than a latch.
- **`NexusProviderOptions`** - `targetingTtl` (30 s), `maxTargetingKeys` (10 000) and `addonSuppression` (300 s), each validated at construction with the option named in the failure. Under PHP-FPM the provider lives for one request, so these bound a single request's evaluations; in a CLI daemon or queue worker the TTL applies as written.
- **`NexusClient::findFlag()`** returns `?bool`, distinguishing a flag that does not exist from one that exists and is off. `getFlag()` is expressed in terms of it, unchanged in behaviour.
- **Distribution on Packagist.** `composer require westyx/nexus` now works with no repository configuration. The GitLab Composer registry continues to serve the package for projects already installing from it.

### Changed

- **The provider's type-mismatch message names the type that arrived**, so a mistyped config is findable without reading the snapshot.
- **The provider takes its logger from the OpenFeature SDK's `LoggerAwareTrait`** (`setLogger()`), rather than adding an option of its own.
- **The OpenFeature tests run on every advertised PHP version.** They previously ran only on 8.3, in a job of their own that installed the parent through a path repository; inside one package they join the 8.3/8.4/8.5 matrix and are covered by PHPStan at level 8 like the rest of the source.

## v0.11.0 - 2026-07-30

### Breaking changes

- **Guzzle is no longer a dependency.** The SDK is built on PSR-18 (`ClientInterface`) and PSR-17 (request/stream factories), and falls back to `php-http/discovery` when nothing is supplied. Guzzle 7 implements both, so an application that already uses it keeps working unchanged; an application on Symfony HttpClient or anything else PSR-18 no longer gets a second HTTP stack installed alongside it. Installing `westyx/nexus` now brings 6 packages and about 1 MB.
  - `NexusClient::create()` accepts `?ClientInterface` where it previously accepted `?GuzzleHttp\Client`. A call that passes a Guzzle client positionally needs no change. A parameter or property typed `GuzzleHttp\Client` around your own wrapper does.
  - If your project has no PSR-18 implementation installed, `create()` raises an error naming what to install.
- **`sseReconnectCooldown` is validated.** `0`, a negative value, an empty array, and a non-int array entry are rejected at construction, naming the option, the value, and the array index. Previous versions clamped them.
- **`ttl` must be zero or greater.** A negative TTL is rejected at construction.
- **`Cache::get()` is now `Cache::data()` and `Cache::fresh()`.** Internal type; only relevant if you used it directly.

### Added

- **Laravel service provider.** `WestyxNexus\Laravel\NexusServiceProvider` registers the client as a singleton, resolvable as `NexusClient` or `app('nexus')`. Laravel discovers it automatically. Configuration comes from `config/nexus.php` (publish with `php artisan vendor:publish --tag=nexus-config`; the defaults apply without publishing). The PSR-18 client and the PSR-3 logger are taken from the container when bound, so SDK diagnostics land in the application log with no configuration. Supports Laravel 11, 12 and 13.
- **PSR-3 logging.** The SDK now emits diagnostics through the logger passed to `NexusConfig::$logger`: sync results, SSE connection and event activity, WIF session exchanges, and failures. Values travel in the PSR-3 `$context` array so they can be grouped and queried. Secret values and secret key names are never logged, which a permanent test enforces against a capturing logger.
- **`sseConnectTimeout` and `sseIdleTimeout`.** The live-update stream now has a connection deadline (default 10 s) and a liveness deadline (default 60 s) that resets on every byte, keepalive comments included.
- **`NexusTokenSourceException`.** A `WifConfig::$tokenSource` callback that raises is reported as its own failure, distinct from an expired session, with the original throwable as `getPrevious()`.

### Fixed

- **A `304 Not Modified` sync keeps serving the cached snapshot.** Previously, once the TTL had elapsed, a 304 left reads returning their defaults - `getConfig()` its `$default`, `getFlag()` `false` - until a payload arrived. Since a 304 is the expected answer whenever nothing has changed, this affected steady-state operation of any long-running process. Check whether anything in your logs read as "configuration missing".
- **A transient sync failure serves the last known snapshot** instead of returning defaults. Rejected credentials, a suspended account and an expired WIF session still surface rather than being served from cache.
- **File-type secrets are written into a private directory.** Each client creates its own directory under the system temp directory with a random name and mode `0700`, and the files inside are created `0600` with `O_EXCL`. Secrets materialised by an earlier version were written at the process umask (commonly world-readable) at a path derived from the secret, so two processes holding the same secret shared one file; rotate any file-type secret that ran on a shared host.
- **Status codes map identically on every endpoint.** `evaluateAb()` now recognises 429 (including a quarantine and `Retry-After`), and `setSecret()` recognises 403 and 404. Every endpoint raises the same exception for the same condition.
- **Response bodies are bounded while reading**, not truncated afterwards. An oversized payload raises a size error naming the limit instead of handing a truncated document to the JSON parser.
- **A request body that cannot be encoded as JSON is rejected** instead of being sent empty. `setSecret()` with a value that is not valid UTF-8 previously reported success while storing nothing.
- **A config value of JSON `null` decodes to `null`**, not to the string `"null"`. A config entry with no value returns the caller's default instead of raising.
- **`getSecretFilePath()` refreshes an expired snapshot** like every other accessor, so it stops returning a path for a secret the server has removed.
- **`connectStream()` keeps TTL polling running during its cooldown window.** After repeated connection failures it syncs on the configured TTL for the whole window rather than sleeping through it, so configuration stays current while the stream is down.
- **A trailing slash on `baseUrl` no longer produces a double slash** in request paths.
- **SSE events dispatch at the end of the event block**, per the specification, so a payload spanning several lines is one event.

### Changed

- **`connectStream()` needs a streaming-capable transport** and uses `ext-curl` directly, because PSR-18 cannot express incremental delivery. Without `ext-curl` it raises an actionable error and TTL polling continues to work normally.
- **Static analysis and code style are enforced in CI** - PHPStan at level 8 and PHP-CS-Fixer over source, tests and config alike.
- **The CI matrix covers PHP 8.3, 8.4 and 8.5**, the whole range `php: >=8.3` advertises. Two further jobs verify what a consumer actually receives: that installing the package brings no HTTP stack of its own, and that the SDK works end to end through a non-Guzzle PSR-18 client.

## v0.10.0 - 2026-07-05

- Version alignment across the Westyx Nexus SDK suite.

## v0.9.0 - 2026-07-03

### Added
- **`aws_iam` WIF provider.** New Workload Identity Federation provider for AWS compute that has IAM credentials but no OIDC token (ECS/Fargate, Lambda, plain EC2). The SDK SigV4-signs an STS `GetCallerIdentity` request with the workload's IAM credentials and posts the signed headers + body to the token exchange; Nexus replays it against a pinned STS endpoint to prove the caller's IAM role. The request is never sent to AWS by the SDK, and a fresh signature is produced on every session refresh (keeping the `X-Amz-Date` inside STS's validity window). The signed `X-Nexus-Server-ID` is the base URL host, binding a captured request to this one service. Select it explicitly with `new WifConfig(provider: 'aws_iam')` - it is never auto-detected (resolvable AWS credentials alone are too weak a signal). Optional `WifConfig::$awsRegion` pins the STS region; otherwise the region comes from `AWS_REGION` / `AWS_DEFAULT_REGION`, then an EC2 IMDSv2 fallback. Requires the optional `aws/aws-sdk-php` package (composer `suggest`, not a hard dependency); when it is absent the SDK throws an actionable error naming `composer require aws/aws-sdk-php`.

### Security
- **`https://` enforced on the base URL.** `NexusClient::create()` now rejects a non-`https` base URL so credentials (API key, OIDC token, session JWT) are never sent in cleartext. Plain `http` is allowed only for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`) for local development and tests.
- **WIF session refresh now fails closed on reads.** Read paths (`getConfig`, `getSecret`, `getFlag`, …) transparently refresh an expired/near-expiry WIF session before syncing - previously only writes and syncs did. When WIF is active and refresh fails, a WIF-only client no longer falls back to an empty/absent `X-Nexus-API-Key` header; it raises the new `NexusSessionExpiredException`. A static API-key fallback is used only when an API key was explicitly configured alongside WIF.
- **Bounded metadata reads.** The GCP metadata identity-token response is now capped at 64 KiB, and the token-exchange response at 1 MiB, so a rogue or spoofed responder cannot stream an oversized body.
- **`expires_in` guard.** A missing, zero, or negative `expires_in` in the token-exchange response is clamped to a safe 3600 s floor instead of setting the session expiry in the past, preventing a refresh storm.

### Changed
- **Auto-detection now stats the token file, not just the env var.** `WifProvider::detect()` selects `aws` / `azure` only when `AWS_WEB_IDENTITY_TOKEN_FILE` / `AZURE_FEDERATED_TOKEN_FILE` points at a file that actually exists; a stale env var alone no longer selects a provider. The Azure federated-file (AKS Workload Identity) path is unchanged and remains the Azure token source (F-1A immune).

## v0.8.2 - 2026-07-01

### Fixed
- **WIF GCP now uses the metadata server.** The `gcp` provider read `$GOOGLE_APPLICATION_CREDENTIALS` (a service-account key JSON, not an OIDC token), which the Nexus token exchange rejected. It now requests a Google-signed OIDC identity token from the GCE metadata server (`http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=westyx-nexus`), matching the other SDKs. Verified end-to-end against a real GCE workload.
- **WIF auto-detection aligned with the token sources.** `detect()` keyed on `AWS_ROLE_ARN` / `GOOGLE_APPLICATION_CREDENTIALS` / `AZURE_CLIENT_ID` while `getToken()` consumes different sources, so detection could pick a provider that then failed to produce a token. Detection now checks `AWS_WEB_IDENTITY_TOKEN_FILE`, probes the GCE metadata server for `gcp`, and checks `AZURE_FEDERATED_TOKEN_FILE`.

## v0.8.0 - 2026-06-16

### Added
- **OpenFeature provider** (`westyx/nexus-openfeature`) - new sub-package in `openfeature/` implementing the OpenFeature PHP SDK `Provider` interface. Wraps an existing `NexusClient` and delegates all flag and config lookups to the in-memory cache. `EvaluationContext` is ignored (Nexus has no per-user targeting); all successful resolutions return reason `STATIC`. Supports all five resolution types: boolean, string, integer, float, and object.

## v0.5.1 - 2026-06-03

### Security
- Server response bodies are no longer embedded in exception messages (all HTTP error paths now include status code only).
- File-type secret temp file paths now hash both the key name and value using SHA-256. The key name is never visible on the filesystem.
- WIF token exchange 401 response body removed from exception message.

### Fixed
- `detectKeyType()` now correctly identifies public keys (`wxp_`).
- SSE line buffer capped at 64 KiB to prevent unbounded memory growth from malformed server output.
- `handleStreamEvent()` now includes `flag.toggled` in the list of events that trigger a sync.
- Stream 429 with quarantine body now sleeps until the quarantine expiry without counting as a transport error.
- `connectStream()` correctly handles `NexusQuarantinedException` thrown by `sync()` inside the event loop.
- `authHeaders()` now checks session token expiry before using it as Bearer auth.
- Stale file-type secret temp files are removed on each sync when the corresponding key disappears from the snapshot.
- `cacheOrSync()` serves the stale cache on transient network errors instead of propagating the exception.
- `create()` validates that either `apiKey` or `wif` is configured before making any HTTP calls.
- All sync response body reads are now capped to prevent excessive memory use.
- PHPDoc `@throws` annotations updated to reference public keys consistently.
- Retry loop in `connectStream()` now catches `\Exception` instead of `\Throwable` to avoid masking PHP programming errors.
- Sync 200 response body capped at 10 MB.

### Changed
- **PHP minimum version raised from 8.1 to 8.3.** PHP 8.1 and 8.2 are EOL.
- CI trigger regex hardened with `$` end anchor.
- CI now runs tests on merge request events and `main` branch pushes.
- `publish:gitlab-composer` job restricted to commits on `origin/main` via `git merge-base` ancestry check.

### Breaking changes
- **PHP 8.1 and 8.2 are no longer supported.** Upgrade to PHP 8.3 or later.
