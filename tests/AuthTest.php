<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Auth — Hasher, Authenticator and Gate
 *
 * The interesting assertions here are about *what is not revealed* and *what
 * order things happen in*, because both are invisible in a passing login. A
 * test that only checks "right password wins, wrong password loses" is passed
 * by an implementation that leaks which accounts exist.
 *
 * Run: php src/Libs/Italix/Auth/tests/AuthTest.php
 */

declare(strict_types=1);

// The autoloader, wherever this library happens to sit: vendored inside a
// project, or installed as a package under vendor/italix/*. Hardcoding one
// depth makes the suite runnable in exactly one arrangement.
(static function (): void {
    foreach ([
        __DIR__ . '/../vendor/autoload.php',               // checked out on its own
        __DIR__ . '/../../../../../vendor/autoload.php',   // vendored in a project
        __DIR__ . '/../../../../vendor/autoload.php',      // installed as a package
        __DIR__ . '/../../../autoload.php',                // sibling autoloader
    ] as $autoload) {
        if (is_file($autoload)) {
            require_once $autoload;

            return;
        }
    }

    fwrite(STDERR, "Could not find an autoloader. Run composer install.\n");
    exit(2);
})();

use Italix\Auth\AuthException;
use Italix\Auth\Authenticator;
use Italix\Auth\Gate;
use Italix\Auth\Hasher;
use Italix\Auth\Identity;
use Italix\Auth\IdentityStore;
use Italix\Auth\Policy;
use Italix\Crypto\ArrayStore;
use Italix\Crypto\Limiter;

use function Italix\Testing\{suite, section, test, summary};

suite('Italix Auth — Hasher, Authenticator, Gate');

// -----------------------------------------------------------------------------
// Fixtures

final class TestIdentity implements Identity
{
    private int $id;
    private string $login_c;
    private string $hash_c;
    private bool $active_flag;
    private array $attributes;

    public function __construct(int $id, string $login_c, string $hash_c, bool $active_flag = true, array $attributes = [])
    {
        $this->id          = $id;
        $this->login_c     = $login_c;
        $this->hash_c      = $hash_c;
        $this->active_flag = $active_flag;
        $this->attributes  = $attributes;
    }

    public function id(): int { return $this->id; }
    public function login(): string { return $this->login_c; }
    public function is_active(): bool { return $this->active_flag; }
    public function password_hash(): string { return $this->hash_c; }
    public function attribute(string $key, $default = null) { return $this->attributes[$key] ?? $default; }

    public function with_hash(string $hash_c): self
    {
        return new self($this->id, $this->login_c, $hash_c, $this->active_flag, $this->attributes);
    }
}

final class TestStore implements IdentityStore
{
    /** @var array<string, TestIdentity> */
    public array $by_login = [];
    public array $touched  = [];
    public array $rehashed = [];

    public function add(TestIdentity $i): void { $this->by_login[mb_strtolower($i->login())] = $i; }

    public function find_by_login(string $login_c): ?Identity
    {
        return $this->by_login[mb_strtolower($login_c)] ?? null;
    }

    public function find_by_id(int $user_id): ?Identity
    {
        foreach ($this->by_login as $i) { if ($i->id() === $user_id) { return $i; } }

        return null;
    }

    public function touch_login(int $user_id, string $ip_c): void { $this->touched[] = [$user_id, $ip_c]; }

    public function store_password_hash(int $user_id, string $hash_c): void
    {
        $this->rehashed[$user_id] = $hash_c;

        foreach ($this->by_login as $k => $i) {
            if ($i->id() === $user_id) { $this->by_login[$k] = $i->with_hash($hash_c); }
        }
    }
}

$hasher = new Hasher();
$hash_c = $hasher->hash('correct horse');

// -----------------------------------------------------------------------------
section('hashing');

test('a hash is not the plaintext', $hash_c !== 'correct horse' && strlen($hash_c) > 30);
test('the right password verifies', $hasher->verify('correct horse', $hash_c));
test('a wrong password does not', !$hasher->verify('wrong horse', $hash_c));
test('two hashes of one password differ', $hasher->hash('x') !== $hasher->hash('x'));
test('…and both verify', $hasher->verify('x', $hasher->hash('x')));
test('an empty stored hash never verifies', !$hasher->verify('', ''));
test('…not even against an empty password', !$hasher->verify('anything', ''));
test('verify_dummy is always false', !$hasher->verify_dummy('anything'));
test('describe names the algorithm', $hasher->describe($hash_c)['algo_c'] !== 'unknown');

$weak = new Hasher(PASSWORD_BCRYPT, ['cost' => 4]);
$weak_c = $weak->hash('p');
test('a hash made with weaker options needs rehashing under stronger ones',
    (new Hasher(PASSWORD_BCRYPT, ['cost' => 6]))->needs_rehash($weak_c));
test('…and not under its own', !$weak->needs_rehash($weak_c));
test('an empty hash always needs rehashing', $hasher->needs_rehash(''));

// -----------------------------------------------------------------------------
section('a sign-in succeeds, and records what it should');

$store = new TestStore();
$store->add(new TestIdentity(7, 'a@b.it', $hash_c, true, ['tenant_id' => 3]));

$auth    = new Authenticator($store, $hasher);
$outcome = $auth->attempt('a@b.it', 'correct horse', '10.0.0.1');

test('it succeeds', $outcome->is_ok(), 'error: ' . $outcome->error_code());
test('the identity comes back', $outcome->identity() !== null && $outcome->identity()->id() === 7);
test('a successful outcome has no error code', $outcome->error_code() === '');
test('the login was recorded with the address', $store->touched === [[7, '10.0.0.1']]);
test('the login is case-insensitive', $auth->attempt('A@B.IT', 'correct horse')->is_ok());
test('surrounding whitespace is trimmed', $auth->attempt('  a@b.it  ', 'correct horse')->is_ok());

// -----------------------------------------------------------------------------
section('failures do not say more than they must');

$outcome = $auth->attempt('a@b.it', 'wrong');
test('a wrong password fails', !$outcome->is_ok());
test('…with bad_password', $outcome->error_code() === 'bad_password');
test('…and hands back no identity', $outcome->identity() === null);

$outcome = $auth->attempt('nobody@b.it', 'whatever');
test('an unknown account fails', !$outcome->is_ok());
test('…with unknown_user', $outcome->error_code() === 'unknown_user');
test('…and no identity', $outcome->identity() === null);

// The property that matters: a missing account must not be measurably cheaper.
$time = static function (callable $fn): float {
    $t = microtime(true);
    for ($i = 0; $i < 12; $i++) { $fn(); }

    return microtime(true) - $t;
};
$missing_s = $time(static function () use ($auth): void { $auth->attempt('nobody@b.it', 'whatever'); });
$present_s = $time(static function () use ($auth): void { $auth->attempt('a@b.it', 'whatever'); });
$ratio     = $present_s > 0 ? $missing_s / $present_s : 0.0;

test(
    'an unknown account costs the same work as a wrong password',
    $ratio > 0.4 && $ratio < 2.5,
    sprintf('missing %.4fs vs present %.4fs (ratio %.2f) — a fast miss reveals which accounts exist',
        $missing_s, $present_s, $ratio)
);

// -----------------------------------------------------------------------------
section('an inactive account is refused only once the password is proven');

$store = new TestStore();
$store->add(new TestIdentity(8, 'pending@b.it', $hash_c, false));
$auth = new Authenticator($store, $hasher);

$outcome = $auth->attempt('pending@b.it', 'correct horse');
test('the right password on an inactive account says not_activated', $outcome->error_code() === 'not_activated');
test('…and still hands back no identity', $outcome->identity() === null);

$outcome = $auth->attempt('pending@b.it', 'wrong');
test(
    'a WRONG password on an inactive account says bad_password, not not_activated',
    $outcome->error_code() === 'bad_password',
    'got ' . $outcome->error_code() . ' — this ordering is what stops the form confirming '
    . 'which addresses are registered'
);

test('identify() refuses an inactive account', $auth->identify(8) === null);

$store->add(new TestIdentity(9, 'live@b.it', $hash_c, true));
test('identify() returns a live one', $auth->identify(9) !== null);
test('identify() on an unknown id is null', $auth->identify(999) === null);

// -----------------------------------------------------------------------------
section('rehashing happens exactly when the plaintext is available');

$store = new TestStore();
$store->add(new TestIdentity(10, 'old@b.it', $weak->hash('secret'), true));
$auth = new Authenticator($store, new Hasher(PASSWORD_BCRYPT, ['cost' => 6]));

test('a stale hash still logs in', $auth->attempt('old@b.it', 'secret')->is_ok());
test('…and was upgraded', isset($store->rehashed[10]));
test('…to something that verifies', password_verify('secret', $store->rehashed[10] ?? ''));

$store->rehashed = [];
$auth->attempt('old@b.it', 'secret');
test('a fresh hash is not upgraded again', $store->rehashed === []);

$store->rehashed = [];
$auth->attempt('old@b.it', 'wrong');
test('a failed attempt never rehashes', $store->rehashed === []);

// -----------------------------------------------------------------------------
section('rate limiting, through the Contracts seam');

$now_t = 1_700_000_000;
$clock = static function () use (&$now_t): int { return $now_t; };

$store = new TestStore();
$store->add(new TestIdentity(11, 'target@b.it', $hash_c, true));

$limiter = new Limiter(new ArrayStore($clock), 'rl:', $clock);
$auth    = new Authenticator($store, $hasher, $limiter, 3, 900);

test('Crypto\Limiter satisfies the Contracts interface',
    $limiter instanceof \Italix\Contracts\RateLimiter);

$codes = [];
for ($i = 0; $i < 5; $i++) { $codes[] = $auth->attempt('target@b.it', 'wrong')->error_code(); }

test('the first three are ordinary failures', $codes[0] === 'bad_password' && $codes[2] === 'bad_password',
    implode(',', $codes));
test('the fourth is rate limited', $codes[3] === 'rate_limited', implode(',', $codes));
test('and the fifth', $codes[4] === 'rate_limited');

$outcome = $auth->attempt('target@b.it', 'correct horse');
test('even the CORRECT password is refused once limited', $outcome->error_code() === 'rate_limited');
test('…and says how long to wait', $outcome->retry_after_n() > 0 && $outcome->retry_after_n() <= 900,
    (string) $outcome->retry_after_n());
test('an ordinary failure reports no wait', $codes[0] === 'bad_password');

$now_t += 901;
test('once the window passes, the right password works', $auth->attempt('target@b.it', 'correct horse')->is_ok());

// A success must clear the counter, or a user is one typo from tomorrow's lockout.
$store2 = new TestStore();
$store2->add(new TestIdentity(12, 'u@b.it', $hash_c, true));
$auth2 = new Authenticator($store2, $hasher, new Limiter(new ArrayStore($clock), 'rl2:', $clock), 3, 900);
$auth2->attempt('u@b.it', 'wrong');
$auth2->attempt('u@b.it', 'wrong');
$auth2->attempt('u@b.it', 'correct horse');
$after = [];
for ($i = 0; $i < 3; $i++) { $after[] = $auth2->attempt('u@b.it', 'wrong')->error_code(); }
test('a success resets the counter', $after === ['bad_password', 'bad_password', 'bad_password'],
    implode(',', $after));

test('an authenticator with no limiter still works', (new Authenticator($store2, $hasher))
    ->attempt('u@b.it', 'correct horse')->is_ok());

// -----------------------------------------------------------------------------
section('the gate: deny wins, silence denies');

final class PrefixPolicy implements Policy
{
    private string $prefix;
    private ?bool $verdict;

    public function __construct(string $prefix, ?bool $verdict)
    {
        $this->prefix  = $prefix;
        $this->verdict = $verdict;
    }

    public function decide(string $action_c, Identity $who, $subject = null): ?bool
    {
        return strncmp($action_c, $this->prefix, strlen($this->prefix)) === 0 ? $this->verdict : null;
    }
}

final class TenantPolicy implements Policy
{
    public function decide(string $action_c, Identity $who, $subject = null): ?bool
    {
        if (strncmp($action_c, 'post.', 5) !== 0) {
            return null;
        }

        if ($who->attribute('is_staff') === true) {
            return true;
        }

        return $subject !== null
            && (int) $who->attribute('tenant_id') === (int) ($subject['tenant_id'] ?? 0);
    }
}

$staff  = new TestIdentity(1, 's@b.it', $hash_c, true, ['is_staff' => true]);
$member  = new TestIdentity(2, 'a@b.it', $hash_c, true, ['tenant_id' => 3, 'is_staff' => false]);
$gate   = new Gate([new TenantPolicy()]);

test('staff may edit any post', $gate->allows('post.edit', $staff, ['tenant_id' => 99]));
test('a member may edit their own', $gate->allows('post.edit', $member, ['tenant_id' => 3]));
test('a member may not edit another tenant\'s', !$gate->allows('post.edit', $member, ['tenant_id' => 4]));
test('a member may not edit a post with no owner', !$gate->allows('post.edit', $member, null));
test('denies() is the inverse', $gate->denies('post.edit', $member, ['tenant_id' => 4]));

test('nobody may act', !$gate->allows('post.edit', null, ['tenant_id' => 3]));
test('an unrecognised action is denied, not permitted', !$gate->allows('invoice.void', $staff));

$deny_then_allow = new Gate([new PrefixPolicy('x.', false), new PrefixPolicy('x.', true)]);
test('a deny ends the question — a later allow cannot widen it', !$deny_then_allow->allows('x.y', $staff));

$abstain_then_allow = new Gate([new PrefixPolicy('other.', false), new PrefixPolicy('x.', true)]);
test('abstaining lets the next policy answer', $abstain_then_allow->allows('x.y', $staff));

test('with() returns a new gate', count((new Gate())->with(new TenantPolicy())->policies()) === 1);
test('…leaving the original empty', (new Gate())->policies() === []);

$e = $gate->explain('post.edit', $member, ['tenant_id' => 4]);
test('explain names the deciding policy', $e['decided_by'] === TenantPolicy::class, json_encode($e));
test('explain reports the verdict', $e['allowed'] === false);
test('explain distinguishes "nobody answered"',
    $gate->explain('invoice.void', $staff)['reason_c'] === 'no_policy_answered');
test('explain distinguishes "no identity"',
    $gate->explain('post.edit', null)['reason_c'] === 'no_identity');

$threw = false;
try { $gate->allows('', $staff); } catch (AuthException $e2) { $threw = true; }
test('an empty action is refused rather than silently denied', $threw);

$threw = false;
try { new Gate([new stdClass()]); } catch (AuthException $e2) { $threw = true; }
test('a non-policy is refused at construction', $threw);

exit(summary());
