<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Auth - Policy
 *
 * @package Italix\Auth
 */

declare(strict_types=1);

namespace Italix\Auth;

/**
 * One opinion about whether an identity may do something.
 *
 * **A policy may abstain**, and that is the design. Returning `null` means "not
 * my question" — the same honesty as `Outcome::deferred()` in `Italix\Rules`,
 * where a check that cannot answer says so instead of quietly passing.
 *
 * The alternative, where every policy must return a boolean, forces each one to
 * vote `false` on questions it knows nothing about, and then the gate cannot
 * tell "denied" from "nobody was asked".
 *
 * @example
 * final class PostPolicy implements Policy
 * {
 *     public function decide(string $action_c, Identity $who, $subject = null): ?bool
 *     {
 *         if (strpos($action_c, 'post.') !== 0) {
 *             return null;                                   // not mine
 *         }
 *
 *         if ($who->attribute('is_staff') === true) {
 *             return true;
 *         }
 *
 *         return $subject !== null
 *             && (int) $who->attribute('tenant_id') === (int) $subject['tenant_id'];
 *     }
 * }
 */
interface Policy
{
    /**
     * @param  string     $action_c a dotted verb: 'post.edit', 'invoice.void'
     * @param  mixed|null $subject  the thing being acted on, when there is one
     * @return bool|null            true to allow, false to deny, null to abstain
     */
    public function decide(string $action_c, Identity $who, $subject = null): ?bool;
}
