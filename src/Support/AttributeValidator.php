<?php

declare(strict_types=1);

namespace WestyxNexus\Support;

/**
 * Validates the targeting attributes of an evaluate-ab call.
 *
 * The endpoint binds attributes as a string-to-string map and cohort conditions
 * compare the values as strings, so a non-string value was always rejected with
 * a 400. Checking here rather than relaying that 400 adds the one thing the
 * server cannot say as precisely: which attribute, at the call site, before a
 * request goes out.
 *
 * Nothing is stringified. No conversion is lossless - an integer above 2^53 does
 * not survive a float, and an array has no form the matcher accepts - and a
 * coerced value that then matches no cohort rule is harder to diagnose than one
 * the caller was told about.
 */
final class AttributeValidator
{
    /**
     * @param array<string, mixed> $attributes
     *
     * @return array<string, string>
     *
     * @throws \InvalidArgumentException when a value is neither a string nor null
     */
    public static function validated(array $attributes, string $operation): array
    {
        // Sorted, so a call carrying several offending values always names the
        // same one. PHP array order is insertion order, and a caller building
        // attributes from a loop or array_merge has no order worth relying on.
        $keys = array_keys($attributes);
        sort($keys, SORT_STRING);

        $validated = [];
        foreach ($keys as $key) {
            $value = $attributes[$key];

            // A null attribute is unset, not the empty string: kept as "" it
            // would satisfy an `eq ""` cohort rule, while an absent attribute
            // follows the documented "a missing attribute does not match" path.
            if ($value === null) {
                continue;
            }

            if (!is_string($value)) {
                throw new \InvalidArgumentException(sprintf(
                    "nexus: %s attribute '%s' must be a string, got %s - targeting compares attributes as strings, so pass the value in the form the cohort rule matches",
                    $operation,
                    (string) $key,
                    get_debug_type($value),
                ));
            }

            $validated[(string) $key] = $value;
        }

        return $validated;
    }
}
