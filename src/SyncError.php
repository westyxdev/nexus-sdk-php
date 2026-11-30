<?php

declare(strict_types=1);

namespace WestyxNexus;

/**
 * A resource the server reported it did not deliver, and why. Never carries a value.
 */
final class SyncError
{
    /** At most this many entries are kept from one sync. */
    private const MAX_ENTRIES = 200;

    /**
     * @param string      $code         `secret_not_set`, `config_unresolved_secret`, or a code a newer server adds
     * @param string      $resourceType `secret` or `config`
     * @param string      $key          the key of the resource that was not delivered
     * @param string|null $secret       `config_unresolved_secret` only: the secret the config references
     * @param string      $detail       a sentence explaining the omission
     */
    public function __construct(
        public readonly string $code,
        public readonly string $resourceType,
        public readonly string $key,
        public readonly ?string $secret,
        public readonly string $detail,
    ) {
    }

    /**
     * The well-formed entries of a sync payload's `errors` array; a malformed one never fails a sync.
     *
     * @param array<mixed> $body
     *
     * @return list<self>
     */
    public static function parseAll(array $body): array
    {
        $raw = $body['errors'] ?? null;
        if (!is_array($raw)) {
            return [];
        }

        $out = [];
        foreach (array_slice(array_values($raw), 0, self::MAX_ENTRIES) as $item) {
            if (!is_array($item)) {
                continue;
            }
            $code = self::text($item['code'] ?? null);
            $type = self::text($item['resource_type'] ?? null);
            $key = self::text($item['key'] ?? null);
            if ($code === null || $type === null || $key === null) {
                continue;
            }
            $out[] = new self($code, $type, $key, self::text($item['secret'] ?? null), self::text($item['detail'] ?? null) ?? '');
        }

        return $out;
    }

    /**
     * The entries of $current that $previous did not already report.
     *
     * @param list<self> $previous
     * @param list<self> $current
     *
     * @return list<self>
     */
    public static function newSince(array $previous, array $current): array
    {
        $seen = [];
        foreach ($previous as $e) {
            $seen[$e->identity()] = true;
        }

        return array_values(array_filter($current, static fn (self $e): bool => !isset($seen[$e->identity()])));
    }

    private function identity(): string
    {
        return json_encode([$this->code, $this->resourceType, $this->key, $this->secret], JSON_THROW_ON_ERROR);
    }

    private static function text(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }
}
