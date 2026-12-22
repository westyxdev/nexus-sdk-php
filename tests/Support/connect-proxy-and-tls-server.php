<?php

declare(strict_types=1);

/**
 * Local loopback helper for ClosedNetworkTest:
 *   php connect-proxy-and-tls-server.php tls <certFile> <keyFile> [sync|stream|token-exchange|http]
 *   php connect-proxy-and-tls-server.php proxy
 *
 * Prints the bound port on line 1 of stdout and flushes immediately.
 * In `proxy` mode, handles HTTP/1.1 CONNECT tunneling and records each
 * target host:port to a second optional argv file path so tests can prove
 * traffic actually traversed the proxy (even with NO_PROXY=* set).
 */

$mode = $argv[1] ?? '';
if ($mode === 'proxy') {
    $logFile = $argv[2] ?? '';
    runConnectProxy($logFile);

    exit(0);
}

if ($mode === 'tls') {
    $certFile = $argv[2] ?? '';
    $keyFile = $argv[3] ?? '';
    $routeMode = $argv[4] ?? 'sync';
    runTlsServer($certFile, $keyFile, $routeMode);

    exit(0);
}

fwrite(STDERR, "usage: connect-proxy-and-tls-server.php <proxy|tls> ...\n");
exit(1);

function runConnectProxy(string $logFile): void
{
    $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if ($server === false) {
        fwrite(STDERR, "proxy bind failed: {$errstr}\n");
        exit(1);
    }

    $name = stream_socket_get_name($server, false);
    if (!is_string($name) || !preg_match('/:(\d+)$/', $name, $m)) {
        fwrite(STDERR, "proxy get_name failed\n");
        exit(1);
    }
    fwrite(STDOUT, $m[1] . "\n");
    fflush(STDOUT);

    $deadline = microtime(true) + 30.0;
    while (microtime(true) < $deadline) {
        $read = [$server];
        $write = null;
        $except = null;
        $changed = @stream_select($read, $write, $except, 1);
        if ($changed === false || $changed === 0) {
            continue;
        }
        $client = @stream_socket_accept($server, 1);
        if ($client === false) {
            continue;
        }

        handleProxyClient($client, $logFile);
    }
    fclose($server);
}

/**
 * @param resource $client
 */
function handleProxyClient($client, string $logFile): void
{
    stream_set_timeout($client, 5);
    $requestLine = fgets($client, 4096);
    if ($requestLine === false) {
        fclose($client);

        return;
    }

    while (($header = fgets($client, 4096)) !== false) {
        if ($header === "\r\n" || $header === "\n") {
            break;
        }
    }

    if (!preg_match('#^CONNECT\s+([^:\s]+):(\d+)\s+HTTP/1\.[01]#i', trim($requestLine), $m)) {
        fwrite($client, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        fclose($client);

        return;
    }

    $target = $m[1] . ':' . $m[2];
    if ($logFile !== '') {
        file_put_contents($logFile, $target . "\n", FILE_APPEND);
    }

    $upstream = @stream_socket_client('tcp://' . $target, $errno, $errstr, 5);
    if ($upstream === false) {
        fwrite($client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        fclose($client);

        return;
    }

    fwrite($client, "HTTP/1.1 200 Connection established\r\nProxy-Agent: test-connect\r\n\r\n");
    fflush($client);

    stream_set_blocking($client, false);
    stream_set_blocking($upstream, false);

    $relayDeadline = microtime(true) + 10.0;
    while (microtime(true) < $relayDeadline) {
        $r = [];
        if (!feof($client)) {
            $r[] = $client;
        }
        if (!feof($upstream)) {
            $r[] = $upstream;
        }
        if ($r === []) {
            break;
        }
        $w = null;
        $e = null;
        $n = @stream_select($r, $w, $e, 0, 200_000);
        if ($n === false) {
            break;
        }
        if ($n === 0) {
            continue;
        }
        $alive = true;
        foreach ($r as $sock) {
            $data = @fread($sock, 16384);
            if ($data === false || $data === '') {
                $alive = false;
                break;
            }
            $dest = $sock === $client ? $upstream : $client;
            $written = 0;
            $len = strlen($data);
            while ($written < $len) {
                $sent = @fwrite($dest, substr($data, $written));
                if ($sent === false) {
                    $alive = false;
                    break 2;
                }
                if ($sent === 0) {
                    usleep(1000);
                    continue;
                }
                $written += $sent;
            }
        }
        if (!$alive) {
            break;
        }
    }

    fclose($upstream);
    fclose($client);
}

function runTlsServer(string $certFile, string $keyFile, string $routeMode): void
{
    $context = stream_context_create([
        'ssl' => [
            'local_cert' => $certFile,
            'local_pk' => $keyFile,
            'allow_self_signed' => false,
            'verify_peer' => false,
            'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_SERVER | STREAM_CRYPTO_METHOD_TLSv1_3_SERVER,
        ],
    ]);

    $server = stream_socket_server(
        'tls://127.0.0.1:0',
        $errno,
        $errstr,
        STREAM_SERVER_BIND | STREAM_SERVER_LISTEN,
        $context,
    );
    if ($server === false) {
        fwrite(STDERR, "tls bind failed: {$errstr}\n");
        exit(1);
    }

    $name = stream_socket_get_name($server, false);
    if (!is_string($name) || !preg_match('/:(\d+)$/', $name, $m)) {
        fwrite(STDERR, "tls get_name failed\n");
        exit(1);
    }
    fwrite(STDOUT, $m[1] . "\n");
    fflush(STDOUT);

    $deadline = microtime(true) + 30.0;
    while (microtime(true) < $deadline) {
        $read = [$server];
        $write = null;
        $except = null;
        $changed = @stream_select($read, $write, $except, 1);
        if ($changed === false || $changed === 0) {
            continue;
        }
        $conn = @stream_socket_accept($server, 5);
        if ($conn === false) {
            continue;
        }
        stream_set_timeout($conn, 5);
        $requestLine = fgets($conn, 4096);
        if ($requestLine === false) {
            fclose($conn);
            continue;
        }
        $contentLength = 0;
        while (($line = fgets($conn, 4096)) !== false) {
            if ($line === "\r\n" || $line === "\n") {
                break;
            }
            if (stripos($line, 'Content-Length:') === 0) {
                $contentLength = (int) trim(substr($line, strlen('Content-Length:')));
            }
        }
        if ($contentLength > 0) {
            fread($conn, $contentLength);
        }

        $path = '/';
        if (preg_match('#^[A-Z]+\s+(\S+)\s+HTTP/#', trim($requestLine), $pm)) {
            $path = $pm[1];
        }

        respondTlsRequest($conn, $path, $routeMode);
        fclose($conn);
    }
    fclose($server);
}

/**
 * @param resource $conn
 */
function respondTlsRequest($conn, string $path, string $routeMode): void
{
    if ($path === '/v1/stream' || $routeMode === 'stream') {
        $body = "event: resync\ndata: {\"ok\":true}\n\n"
            . "event: flag.toggled\ndata: {\"key\":\"wxnet\"}\n\n";
        fwrite(
            $conn,
            "HTTP/1.1 200 OK\r\n"
            . "Content-Type: text/event-stream\r\n"
            . "Cache-Control: no-cache\r\n"
            . 'Content-Length: ' . strlen($body) . "\r\n"
            . "Connection: close\r\n\r\n"
            . $body,
        );
        fflush($conn);

        return;
    }

    if ($path === '/v1/auth/token-exchange') {
        $body = json_encode([
            'session_token' => 'wxnet-test-session-token',
            'expires_in' => 3600,
        ], JSON_THROW_ON_ERROR);
    } else {
        $body = json_encode([
            'key_type' => 'sk',
            'service_kind' => 'backend',
            'configs' => ['tunnel' => ['value' => 'ok']],
            'secrets' => ['api_secret' => ['type' => 'text', 'value' => 's3cr3t']],
            'flags' => ['wxnet_enabled' => ['is_active' => true]],
        ], JSON_THROW_ON_ERROR);
    }

    fwrite(
        $conn,
        "HTTP/1.1 200 OK\r\n"
        . "Content-Type: application/json\r\n"
        . 'Content-Length: ' . strlen($body) . "\r\n"
        . "Connection: close\r\n\r\n"
        . $body,
    );
    fflush($conn);
}
