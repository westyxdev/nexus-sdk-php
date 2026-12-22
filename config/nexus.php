<?php

declare(strict_types=1);

/**
 * Westyx Nexus SDK configuration.
 *
 * Publish it with:
 *   php artisan vendor:publish --tag=nexus-config
 *
 * Publishing is optional - these defaults apply either way, so setting the
 * environment variables below is enough to get a working client.
 */
return [
    /*
     * Your service endpoint, e.g. https://yourslug.westyx.dev. Empty reads
     * WESTYX_SERVICE_ENDPOINT, which `westyx dev run` sets.
     */
    'base_url' => env('NEXUS_BASE_URL', ''),

    /*
     * A secret key (wxs_...) for backend services, or a public key (wxp_...)
     * for read-only use. Leave empty when authenticating with Workload
     * Identity Federation.
     */
    'api_key' => env('NEXUS_API_KEY', ''),

    /*
     * How long a synced snapshot stays fresh, in seconds. Reads inside the
     * window are served from memory; the first read after it triggers one
     * sync. 0 re-syncs on every read.
     */
    'ttl' => env('NEXUS_TTL', 60),

    /*
     * The log channel SDK diagnostics are written to. Null uses the
     * application's default channel; set it to a dedicated channel to keep SDK
     * output separate. The SDK never logs a secret value; key names appear so a
     * line can say which secret it is about.
     */
    'log_channel' => env('NEXUS_LOG_CHANNEL'),

    /*
     * Log a warning for each config or secret the server newly reports it did
     * not deliver (a secret with no value, a config referencing one). The list
     * itself is always available from NexusClient::syncErrors().
     */
    'log_sync_errors' => env('NEXUS_LOG_SYNC_ERRORS', true),

    /*
     * Closed-network HTTP/1.1 CONNECT proxy (wxnet-sidecar). Null defers to
     * WESTYX_CLOSED_NETWORK in NexusConfig so explicit config vs. environment
     * precedence matches the rest of the SDK. Setting proxy_url implicitly
     * enables proxy mode unless closed_network is explicitly false (conflict).
     */
    'closed_network' => null,

    /*
     * Loopback proxy port (1..65535; null defers to WESTYX_PROXY_PORT or 24790).
     * Validated even when proxy mode is disabled.
     */
    'proxy_port' => null,

    /*
     * Full http:// proxy URL override (e.g. http://wxnet-sidecar:24790; null
     * defers to WESTYX_PROXY_URL). Must use http:// with no userinfo, path,
     * query string, or fragment.
     */
    'proxy_url' => null,

    /*
     * Path to a custom Root CA PEM file augmenting the default system CA
     * bundle (null defers to WESTYX_CA_CERT).
     */
    'ca_cert_file' => null,

    /*
     * Live updates (NexusClient::connectStream), for queue workers and console
     * commands. Not used by ordinary HTTP requests.
     */
    'sse' => [
        'connect_timeout' => env('NEXUS_SSE_CONNECT_TIMEOUT', 10),
        'idle_timeout' => env('NEXUS_SSE_IDLE_TIMEOUT', 60),

        /*
         * Minutes to keep TTL-polling before retrying the stream after
         * repeated connection failures. An int is a fixed delay; an array is a
         * schedule whose last entry repeats. Null uses [5, 10, 20, 40, 60].
         */
        'reconnect_cooldown' => null,
    ],

    /*
     * Workload Identity Federation. With this enabled the SDK exchanges the
     * workload's own identity for a short-lived session and no API key is
     * needed. Unset, WIF is on exactly when no API key is configured.
     */
    'wif' => [
        'enabled' => env('NEXUS_WIF_ENABLED'),

        /*
         * kubernetes | aws | aws_iam | gcp | azure | developer | auto
         *
         * `auto` probes the environment in this order, every free filesystem
         * check before every network probe:
         *
         *   aws file -> azure file -> kubernetes file -> gcp probe
         *   -> azure IMDS probe -> developer
         *
         * `developer` is last on purpose: a real cloud credential must always
         * win over one that happens to be on the machine. It reads the session
         * `westyx dev setup` issued and sends it as the Bearer directly - there
         * is no token exchange on that path.
         *
         * An unknown value is refused while this file is read, naming the value
         * and the accepted set, rather than on the first Nexus access.
         */
        'provider' => env('NEXUS_WIF_PROVIDER', 'auto'),

        /*
         * STS region for the aws_iam provider only. Empty resolves it from the
         * standard AWS configuration chain.
         */
        'aws_region' => env('NEXUS_WIF_AWS_REGION', ''),

        /*
         * Audience requested from the provider that issues the token. Empty
         * means the Nexus default, which is what a GCP trust policy expects.
         *
         * The Azure IMDS path requires this set to your app registration's
         * Application ID URI (api://<client-id>): Azure AD rejects the generic
         * default, so the SDK refuses to send it.
         */
        'audience' => env('NEXUS_WIF_AUDIENCE', ''),

        /*
         * A class-string naming a WestyxNexus\WifCredentialSource
         * implementation. When set it is the sole resolver: no provider is
         * detected and no provider branch runs.
         *
         * A class-string rather than a closure, because `php artisan
         * config:cache` var_export()s the merged configuration and a closure
         * cannot survive that. The container resolves it, so an implementation
         * may take constructor dependencies of its own.
         */
        'credential_source' => env('NEXUS_WIF_CREDENTIAL_SOURCE'),
    ],
];
