<?php

declare(strict_types=1);

namespace WestyxNexus;

/**
 * Supplies the WIF credential, replacing the SDK's own provider resolution.
 *
 * Called on every session refresh, so an implementation returns a currently
 * valid credential rather than one cached at construction. An implementation
 * may return any credential shape, including one that needs no exchange.
 *
 * A class implementing this interface survives `php artisan config:cache`,
 * which a closure does not: Laravel resolves it from the container by
 * class-string.
 */
interface WifCredentialSource
{
    public function credential(): WifCredential;
}
