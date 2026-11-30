<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\Support;

use Psr\Log\AbstractLogger;

/**
 * A PSR-3 logger that keeps everything it is given, at every level, so a test
 * can assert both on what was recorded and on what must never appear.
 */
final class CapturingLogger extends AbstractLogger
{
    /** @var list<array{level: string, message: string, context: array<mixed>}> */
    public array $records = [];

    public function log($level, \Stringable|string $message, array $context = []): void
    {
        $this->records[] = [
            'level' => is_scalar($level) ? (string) $level : gettype($level),
            'message' => (string) $message,
            'context' => $context,
        ];
    }

    /** @return list<string> */
    public function messages(): array
    {
        return array_column($this->records, 'message');
    }

    /** @return list<string> messages recorded at $level */
    public function messagesAt(string $level): array
    {
        return array_values(array_map(
            static fn (array $r): string => $r['message'],
            array_filter($this->records, static fn (array $r): bool => $r['level'] === $level),
        ));
    }

    /**
     * Everything that was logged, flattened to one searchable string: message
     * text, context keys, and context values however deeply nested.
     */
    public function flattened(): string
    {
        $parts = [];
        foreach ($this->records as $record) {
            $parts[] = $record['level'];
            $parts[] = $record['message'];
            array_walk_recursive(
                $record['context'],
                static function ($value, int|string $key) use (&$parts): void {
                    $parts[] = (string) $key;
                    $parts[] = is_scalar($value) || $value === null ? var_export($value, true) : gettype($value);
                },
            );
        }

        return implode("\n", $parts);
    }
}
