<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Auth - Exception
 *
 * @package Italix\Auth
 */

declare(strict_types=1);

namespace Italix\Auth;

use RuntimeException;

/**
 * The library cannot proceed: a hashing algorithm that is not available, a
 * policy registered twice, a gate asked about an empty action.
 *
 * Never raised for a failed sign-in. Wrong passwords arrive constantly and by
 * design; they are an `Outcome` with an `error_code()`, the same split
 * `Italix\Rules` and `Italix\Crypto` make.
 */
final class AuthException extends RuntimeException
{
}
