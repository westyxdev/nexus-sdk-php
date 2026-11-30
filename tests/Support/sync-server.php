<?php

/**
 * A one-shot /v1/sync server for the package-shape verification job.
 *
 * Prints the port it bound on the first line of stdout, serves one sync
 * response, and exits. Used by alt-client-probe.php to prove the SDK works
 * against a PSR-18 client that is not Guzzle.
 */

declare(strict_types=1);

$server = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "listen failed: {$errstr}\n");

    exit(1);
}

$name = (string) stream_socket_get_name($server, false);
fwrite(STDOUT, substr($name, (int) strrpos($name, ':') + 1) . "\n");
fflush(STDOUT);

$body = json_encode([
    'key_type' => 'sk',
    'service_kind' => 'backend',
    'configs' => ['db_host' => ['value' => 'replica-01']],
    'secrets' => ['db_pass' => ['value' => 'hunter2', 'type' => 'text']],
    'flags' => ['dark_mode' => ['is_active' => true]],
], JSON_THROW_ON_ERROR);

$client = @stream_socket_accept($server, 15);
if ($client === false) {
    exit(1);
}

$request = '';
while (!str_contains($request, "\r\n\r\n")) {
    $chunk = fread($client, 1024);
    if ($chunk === false || $chunk === '') {
        break;
    }
    $request .= $chunk;
}

fwrite($client, "HTTP/1.1 200 OK\r\n");
fwrite($client, "Content-Type: application/json\r\n");
fwrite($client, 'Content-Length: ' . strlen($body) . "\r\n");
fwrite($client, "Connection: close\r\n\r\n");
fwrite($client, $body);
fclose($client);
fclose($server);
