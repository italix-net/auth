# Changelog — italix/auth

Format: [Keep a Changelog](https://keepachangelog.com/). Versioning policy: `VERSIONING.md` at the
project root.

## [2.0.0] — 2026-08-28

### Changed — BREAKING

`_c` on function/method names is retired in favor of spelling out what the value actually is —
see `src/Libs/Italix/CONVENTIONS.md`, "`_c` is for variables... only." `_c` stays on variables,
parameters, properties and DB columns; only method names changed, no behavior:

- `Outcome::error_c()` → `error_code()`
- `Identity::login_c()` → `login()` — a login/username is free-form, not a bounded code

Also widened, for the same round elsewhere: `require-dev`'s `italix/testing` to `^2.0` (was
`^1.0`) and `require`'s `italix/contracts` to `^2.0` (was `^1.2`).

## [1.0.1] — 2026-08-13

### Legal

- **Licensed under MPL-2.0**, applied 2026-08-13: the `license` field in `composer.json`, a `LICENSE`
  file, and the Exhibit A notice in every source file — MPL §1.4 defines "Covered Software" per file,
  so the per-file header is what makes the licence apply rather than decoration.

  This is a **first declaration, not a relicensing.** The package carried no licence at all before,
  which in most jurisdictions means all rights reserved: nothing had been granted, so nothing is
  taken away and no consumer's position gets worse. That is why it is recorded here rather than
  treated as a breaking change — unlike `italix/orm`, which went Apache-2.0 → MPL-2.0 and took a
  MAJOR because that direction does narrow what a consumer already had.

## [1.0.0] — 2026-08

First release. See `README.md` for usage.

### Added

- **`Identity`** and **`IdentityStore`** — the two interfaces an application implements. The library
  ships **no table**: an authentication package that dictates a schema cannot be adopted by an
  application that already has users, which is every application that would want it. a host application's
  adapter over an existing users table is twelve lines.
- **`Hasher`** — `password_hash()` with the two things applications forget: `verify_dummy()` so a
  missing account costs the same work as a wrong password, and `needs_rehash()` so the one moment
  the plaintext is available is used to upgrade a stale hash.
- **`Authenticator`** / **`Outcome`** — `attempt()` in the order that does not leak. `error_c()`
  returns `unknown_user | bad_password | not_activated | rate_limited`. `identify()` re-establishes
  an identity from a session id and returns null if the account has since been deactivated.
- **`Policy`** / **`Gate`** — abstaining authorization. `explain()` names the deciding policy.
- `functions.php` — `authenticator()`, `hasher()`, `gate()`.

### The order inside `attempt()`, which is the whole design

1. Rate limit **before** the store is touched — refusing early is most of the point.
2. Look up the identity.
3. Hash-compare either way; a missing account burns equal work.
4. Check the password **before** `is_active()`. Reversed, an attacker learns which accounts exist by
   trying a wrong password: "not activated" would arrive without the password ever matching.
5. Reset the counter, rehash if stale, record the login.

Step 4 is asserted twice — once in the library suite, once against the real endpoint — because it is
invisible in a working login and is the step most likely to be "simplified" later.

### The gate's two rules

**Deny wins**: a policy returning false ends the question, so adding a permissive policy cannot
silently widen an existing restriction. **Silence denies**: if every policy abstains the answer is
no, so a typo in an action name does not become an open door.

### Requires

`italix/contracts ^1.2` for `RateLimiter` — the seam house rule 6 prescribes, so `italix/auth` and
`italix/crypto` can co-operate without depending on each other.

### Deliberately not

- **No session handling.** `$_SESSION` belongs to the application and to `italix/mvc`; an auth
  library that writes to it decides the shape of something it does not own. The README shows the
  four lines that follow a successful outcome.
- **No password reset or e-mail verification.** Both need a mail abstraction, which does not exist
  yet — see FRAMEWORK-FUTURE.md §3.2. `Italix\Crypto\Signer` is *not* the answer for reset links
  either: those must be revocable, which means a stored token.
- **No roles table.** Roles are the application's data; policies are the framework's mechanism.
- **No OAuth, no SSO, no "remember me".**
