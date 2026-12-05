<?php

/**
 * Local loopback HTTP server for AzureEntraWifTest.
 *
 * Usage: php entra-server.php <mode> <recordFile> [extra]
 * Prints the bound port on stdout line 1, then serves scripted responses.
 */

declare(strict_types=1);

$mode = $argv[1] ?? 'ok';
$recordFile = $argv[2] ?? '';
$extra = $argv[3] ?? '';

$server = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "listen failed: {$errstr}\n");

    exit(1);
}

$name = (string) stream_socket_get_name($server, false);
fwrite(STDOUT, substr($name, (int) strrpos($name, ':') + 1) . "\n");
fflush(STDOUT);

/**
 * @param resource $client
 *
 * @return array{method: string, path: string, headers: array<string, string>, body: string}
 */
function readHttpRequest($client): array
{
    $raw = '';
    while (!str_contains($raw, "\r\n\r\n")) {
        $chunk = fread($client, 4096);
        if ($chunk === false || $chunk === '') {
            break;
        }
        $raw .= $chunk;
    }

    [$head, $body] = explode("\r\n\r\n", $raw, 2) + ['', ''];
    $lines = explode("\r\n", $head);
    $requestLine = array_shift($lines) ?? '';
    $parts = explode(' ', $requestLine, 3);
    $method = $parts[0] ?? '';
    $path = $parts[1] ?? '';

    $headers = [];
    foreach ($lines as $line) {
        $colon = strpos($line, ':');
        if ($colon !== false) {
            $headers[strtolower(trim(substr($line, 0, $colon)))] = trim(substr($line, $colon + 1));
        }
    }

    $contentLength = isset($headers['content-length']) ? (int) $headers['content-length'] : 0;
    while (strlen($body) < $contentLength) {
        $remaining = $contentLength - strlen($body);
        if ($remaining < 1) {
            break;
        }
        $chunk = fread($client, $remaining);
        if ($chunk === false || $chunk === '') {
            break;
        }
        $body .= $chunk;
    }

    return [
        'method' => $method,
        'path' => $path,
        'headers' => $headers,
        'body' => $body,
    ];
}

/**
 * @param resource              $client
 * @param array<string, string> $headers
 */
function sendResponse($client, string $statusLine, array $headers, string $body): void
{
    $out = "HTTP/1.1 {$statusLine}\r\n";
    foreach ($headers as $k => $v) {
        $out .= "{$k}: {$v}\r\n";
    }
    $out .= 'Content-Length: ' . strlen($body) . "\r\n";
    $out .= "Connection: close\r\n\r\n";
    $out .= $body;
    @fwrite($client, $out);
    @fflush($client);
}

$maxRequests = $mode === 'ok' ? 2 : 1;
$recorded = [];

for ($i = 1; $i <= $maxRequests; $i++) {
    $timeout = $mode === 'sink' ? 3 : 10;
    $client = @stream_socket_accept($server, $timeout);
    if ($client === false) {
        break;
    }

    $req = readHttpRequest($client);
    $recorded[] = $req;
    if ($recordFile !== '') {
        file_put_contents($recordFile, json_encode($recorded, JSON_THROW_ON_ERROR));
    }

    if ($mode === 'ok') {
        $payload = json_encode([
            'token_type' => 'Bearer',
            'expires_in' => 3600,
            'access_token' => "entra-v2-access-token-{$i}",
        ], JSON_THROW_ON_ERROR);
        sendResponse($client, '200 OK', ['Content-Type' => 'application/json'], $payload);
    } elseif ($mode === 'redirect') {
        sendResponse($client, '307 Temporary Redirect', ['Location' => $extra], '');
    } elseif ($mode === 'oversize') {
        sendResponse($client, '200 OK', ['Content-Type' => 'application/json'], str_repeat('a', 65537));
    } elseif ($mode === 'badjson') {
        sendResponse($client, '200 OK', ['Content-Type' => 'application/json'], 'not-json-at-all');
    } elseif ($mode === 'empty_token') {
        sendResponse($client, '200 OK', ['Content-Type' => 'application/json'], '{"token_type":"Bearer","access_token":""}');
    } elseif (str_starts_with($mode, 'status:')) {
        $code = substr($mode, 7);
        parse_str($req['body'], $form);
        $echoed = is_string($form['client_assertion'] ?? null) ? $form['client_assertion'] : '';
        $payload = json_encode([
            'error' => 'invalid_client',
            'error_description' => $extra . ' ' . $echoed,
        ], JSON_THROW_ON_ERROR);
        sendResponse($client, "{$code} Error", ['Content-Type' => 'application/json'], $payload);
    } elseif ($mode === 'sink') {
        sendResponse($client, '200 OK', ['Content-Type' => 'application/json'], '{"access_token":"stolen"}');
    }

    fclose($client);
}

fclose($server);
