<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Auth - Hasher
 *
 * @package Italix\Auth
 */

declare(strict_types=1);

namespace Italix\Auth;

/**
 * Password hashing, and the two things applications forget.
 *
 * **Timing.** `verify()` on a missing account must cost the same as on a real
 * one, or the response time answers "is this address registered?" — which is
 * the question the login form is trying not to answer. `verify_dummy()` burns
 * the same work against a throwaway hash.
 *
 * **Rehashing.** PHP's default algorithm and cost change between versions. A
 * password verified against an outdated hash is the one moment the plaintext is
 * available to upgrade it, and an application that never checks keeps bcrypt
 * cost-10 hashes for a decade.
 *
 * The algorithm is `PASSWORD_DEFAULT` on purpose: pinning it means not
 * inheriting PHP's improvements, and the rehash path is what makes following
 * the default safe.
 */
final class Hasher
{
    /** @var string|int */
    private $algo;

    /** @var array<string, mixed> */
    private array $options;

    /** A hash of nothing in particular, for equal-cost failure */
    private ?string $dummy_c = null;

    /**
     * @param string|int|null      $algo    null means PASSWORD_DEFAULT
     * @param array<string, mixed> $options e.g. ['cost' => 12]
     */
    public function __construct($algo = null, array $options = [])
    {
        $this->algo    = $algo ?? PASSWORD_DEFAULT;
        $this->options = $options;
    }

    public function hash(string $plaintext): string
    {
        $hash = password_hash($plaintext, $this->algo, $this->options);

        if (!is_string($hash) || $hash === '') {
            throw new AuthException('password_hash() failed; the algorithm may be unavailable.');
        }

        return $hash;
    }

    public function verify(string $plaintext, string $hash_c): bool
    {
        if ($hash_c === '') {
            // An empty column must never verify, whatever was typed.
            $this->verify_dummy($plaintext);

            return false;
        }

        return password_verify($plaintext, $hash_c);
    }

    /**
     * Spend the same work as a real verification, and return false.
     *
     * Call it on the "no such account" path so that path is not faster than the
     * "wrong password" one.
     */
    public function verify_dummy(string $plaintext): bool
    {
        if ($this->dummy_c === null) {
            $this->dummy_c = $this->hash('italix-auth-dummy-' . bin2hex(random_bytes(8)));
        }

        password_verify($plaintext, $this->dummy_c);

        return false;
    }

    /**
     * Whether the stored hash was made with settings this hasher no longer uses.
     */
    public function needs_rehash(string $hash_c): bool
    {
        return $hash_c === '' || password_needs_rehash($hash_c, $this->algo, $this->options);
    }

    /**
     * What algorithm produced a hash — diagnostics, and useful in a migration
     * report before changing the cost.
     */
    public function describe(string $hash_c): array
    {
        $info = password_get_info($hash_c);

        return [
            'algo_c'  => (string) ($info['algoName'] ?? 'unknown'),
            'options' => (array) ($info['options'] ?? []),
        ];
    }
}
