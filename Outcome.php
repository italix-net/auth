<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Auth - Outcome
 *
 * @package Italix\Auth
 */

declare(strict_types=1);

namespace Italix\Auth;

/**
 * The result of a sign-in attempt.
 *
 * `error_code()` is a machine code, never a sentence (house rule 3):
 * `unknown_user | bad_password | not_activated | rate_limited`. Translation is
 * the application's job, with an `auth.{code}` key.
 *
 * The codes are distinguishable **here** on purpose, and collapsing them is a
 * decision the application gets to make in its own message file. Showing
 * "invalid credentials" for both `unknown_user` and `bad_password` avoids
 * telling an attacker which addresses are registered; showing `not_activated`
 * separately is usually worth the disclosure because otherwise the user has no
 * idea why a correct password is rejected. A library that pre-decided that
 * trade-off would be wrong for half its consumers.
 */
final class Outcome
{
    private bool $ok_flag;
    private string $error_c;
    private ?Identity $identity;
    private int $retry_after_n;

    private function __construct(bool $ok_flag, string $error_c, ?Identity $identity, int $retry_after_n = 0)
    {
        $this->ok_flag       = $ok_flag;
        $this->error_c       = $error_c;
        $this->identity      = $identity;
        $this->retry_after_n = $retry_after_n;
    }

    public static function ok(Identity $identity): self
    {
        return new self(true, '', $identity);
    }

    public static function failed(string $error_c, int $retry_after_n = 0): self
    {
        return new self(false, $error_c, null, $retry_after_n);
    }

    public function is_ok(): bool
    {
        return $this->ok_flag;
    }

    /** '' when successful; otherwise unknown_user | bad_password | not_activated | rate_limited */
    public function error_code(): string
    {
        return $this->error_c;
    }

    /**
     * The identity, and only when the attempt succeeded.
     *
     * Null on failure even for `bad_password`, where the account was found:
     * handing back an identity the caller is not entitled to act on is how a
     * "log the failed attempt" feature turns into a session.
     */
    public function identity(): ?Identity
    {
        return $this->identity;
    }

    /** Seconds until another attempt is allowed; 0 unless rate limited. */
    public function retry_after_n(): int
    {
        return $this->retry_after_n;
    }
}
