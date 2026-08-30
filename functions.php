<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Auth - factory functions
 *
 * @package Italix\Auth
 */

declare(strict_types=1);

namespace Italix\Auth;

use Italix\Contracts\RateLimiter;

if (!function_exists(__NAMESPACE__ . '\authenticator')) {

    function authenticator(
        IdentityStore $store,
        ?Hasher $hasher = null,
        ?RateLimiter $limiter = null
    ): Authenticator {
        return new Authenticator($store, $hasher, $limiter);
    }

    function hasher($algo = null, array $options = []): Hasher
    {
        return new Hasher($algo, $options);
    }

    /**
     * @param Policy[] $policies
     */
    function gate(array $policies = []): Gate
    {
        return new Gate($policies);
    }
}
