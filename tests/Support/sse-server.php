<?php

/**
 * A single-connection SSE server used by CurlSseTransportTest.
 *
 * Run as: php sse-server.php <port> <mode>
 *
 * Modes:
 *   events   - send three SSE events, then close
 *   split    - send one event across several TCP writes, splitting a multi-byte
 *              character and a line terminator across the boundary
 *   silent   - accept the connection, send headers, then send nothing (drives
 *              the idle deadline)
 *   status   - reply 429 with a quarantine body
 *   headers  - echo the received request headers back as one SSE data line
 */

declare(strict_types=1);

$port = (int) ($argv[1] ?? 0);
$mode = (string) ($argv[2] ?? 'events');

$server = @stream_socket_server("tcp://127.0.0.1:{$port}", $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "listen failed: {$errstr}\n");

    exit(1);
}

// Tell the parent which port was bound, then start accepting.
$name = stream_socket_get_name($server, false);
fwrite(STDOUT, substr((string) $name, strrpos((string) $name, ':') + 1) . "\n");
fflush(STDOUT);

$client = @stream_socket_accept($server, 10);
if ($client === false) {
    exit(1);
}

// Read the request head.
$request = '';
while (!str_contains($request, "\r\n\r\n")) {
    $chunk = fread($client, 1024);
    if ($chunk === false || $chunk === '') {
        break;
    }
    $request .= $chunk;
}

if ($mode === 'huge-error') {
    $chunk = str_repeat('E', 8192);
    fwrite($client, "HTTP/1.1 500 Internal Server Error\r\n");
    fwrite($client, "Content-Type: text/plain\r\n");
    fwrite($client, "Connection: close\r\n\r\n");
    for ($i = 0; $i < 200; ++$i) {
        if (@fwrite($client, $chunk) === false) {
            break;
        }
    }
    fclose($client);
    fclose($server);

    exit(0);
}

if ($mode === 'status') {
    $body = '{"error":"quarantined","reason":"bulk_delete","expires_at":"2026-06-01T11:00:00Z"}';
    fwrite($client, "HTTP/1.1 429 Too Many Requests\r\n");
    fwrite($client, "Content-Type: application/json\r\n");
    fwrite($client, 'Content-Length: ' . strlen($body) . "\r\n\r\n");
    fwrite($client, $body);
    fclose($client);
    fclose($server);

    exit(0);
}

fwrite($client, "HTTP/1.1 200 OK\r\n");
fwrite($client, "Content-Type: text/event-stream\r\n");
fwrite($client, "Cache-Control: no-cache\r\n");
fwrite($client, "Connection: keep-alive\r\n\r\n");
fflush($client);

switch ($mode) {
    case 'events':
        fwrite($client, ": keepalive\n\n");
        fwrite($client, "event: resync\ndata: {}\n\n");
        fwrite($client, "id: 7\nevent: flag.toggled\ndata: {\"key\":\"x\"}\n\n");
        fwrite($client, "event: secret.updated\ndata: {}\n\n");
        break;

    case 'split':
        // "árvíztűrő" split mid-character, and a line terminator split too.
        $payload = "event: resync\ndata: {\"note\":\"árvíztűrő\"}\n\n";
        $cut = 22; // lands inside the multi-byte sequence
        fwrite($client, substr($payload, 0, $cut));
        fflush($client);
        usleep(50_000);
        fwrite($client, substr($payload, $cut));
        break;

    case 'headers':
        $line = str_replace(["\r", "\n"], ['', '\\n'], $request);
        fwrite($client, "event: resync\ndata: {$line}\n\n");
        break;

    case 'cr-bom':
        // UTF-8 BOM followed by standalone \r and \r\n endings.
        fwrite($client, "\xEF\xBB\xBFevent: resync\rdata: {}\r\r");
        break;

    case 'silent':
        // Headers only: the connection stays open and idle.
        sleep(30);
        break;
}

fflush($client);
fclose($client);
fclose($server);
