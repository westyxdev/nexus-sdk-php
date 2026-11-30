<?php

/**
 * Proves the SDK works against a PSR-18 client that is not Guzzle.
 *
 * The claim the package makes is that a consumer's existing HTTP stack is the
 * one used, and that claim is only worth anything if something exercises it.
 * This probe installs Symfony HttpClient instead of Guzzle, lets discovery find
 * it, and reads a config, a secret and a flag through it.
 *
 * Run as: php alt-client-probe.php <port>
 */

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;

$port = (int) ($argv[1] ?? 0);
if ($port === 0) {
    fwrite(STDERR, "usage: alt-client-probe.php <port>\n");

    exit(1);
}

if (class_exists(\GuzzleHttp\Client::class)) {
    fwrite(STDERR, "FAIL: Guzzle is installed; this probe must run without it\n");

    exit(1);
}

$client = NexusClient::create(new NexusConfig(
    baseUrl: "http://127.0.0.1:{$port}",
    apiKey: 'wxs_probe',
    ttl: 60,
));

$failures = [];

if ($client->getConfig('db_host') !== 'replica-01') {
    $failures[] = 'config value did not survive the round trip';
}
if ($client->getSecret('db_pass') !== 'hunter2') {
    $failures[] = 'secret value did not survive the round trip';
}
if ($client->getFlag('dark_mode') !== true) {
    $failures[] = 'flag value did not survive the round trip';
}

if ($failures !== []) {
    fwrite(STDERR, "FAIL:\n - " . implode("\n - ", $failures) . "\n");

    exit(1);
}

fwrite(STDOUT, "OK: the SDK works through a non-Guzzle PSR-18 client\n");
