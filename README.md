# PermitCore C++ SDK

Official C++ client for [PermitCore](https://permitcore.dev) license management.

**Requirements:** C++17, CMake 3.14+, nlohmann/json >=3.11.3 (header-only build dependency), libcurl and OpenSSL (`libssl`/`libcrypto`) at link time. OpenSSL is very likely already linked in transitively via libcurl's own TLS backend on most systems, but it's declared as an explicit, direct dependency here (used for offline activation token verification — see below) rather than relied on accidentally.

On Debian/Ubuntu:

```bash
apt-get install libcurl4-openssl-dev libssl-dev nlohmann-json3-dev
```

---

## Installation

**Via vcpkg** (custom registry — this SDK isn't in the curated vcpkg/Conan Center indexes):

Resolve the current registry commit, then paste its 40-character hash as `baseline` in
your project's `vcpkg-configuration.json`:

```bash
git ls-remote https://github.com/permitCore-spec/permitcore-vcpkg-registry HEAD
```

```json
{
  "registries": [
    {
      "kind": "git",
      "repository": "https://github.com/permitCore-spec/permitcore-vcpkg-registry",
      "baseline": "REPLACE_WITH_REGISTRY_HEAD_COMMIT",
      "packages": ["permitcore-sdk"]
    }
  ]
}
```

```bash
vcpkg install permitcore-sdk
```

```cmake
find_package(permitcore-sdk CONFIG REQUIRED)
target_link_libraries(your_app PRIVATE permitcore::permitcore)
```

**Or vendor it directly via CMake** (as before, no registry needed):

```cmake
add_subdirectory(SDKs/cpp)
target_link_libraries(your_app PRIVATE permitcore)
```

---

## Quick start

```cpp
#include <permitcore/permit_client.hpp>

permitcore::PermitClient client("https://your-instance.com");

try {
    auto result = client.validate("PERMIT-XXXX-XXXX-XXXX-XXXX");
    if (result.is_valid) {
        std::cout << "Valid! Product: " << result.product_name << "\n";
    }
} catch (const permitcore::PermitException& e) {
    std::cerr << "PermitCore error: " << e.what() << "\n";
}
```

---

## Validate

```cpp
auto result = client.validate(license_key);
// or, with version enforcement:
auto result = client.validate(license_key, "2.3.1");
```

`validate()` sends the key as a `POST` body (never in the URL) and never consumes an activation slot. On a network failure it falls back to the local disk cache automatically, as long as the license has an offline grace period configured — it only throws `PermitException` when the server is unreachable **and** no usable cache exists.

---

## Activate

```cpp
permitcore::ActivateOptions opts;
opts.device_id   = "sha256-of-hardware-fingerprint";
opts.device_name = "My-Workstation";
opts.version     = "2.3.1";

auto result = client.activate(license_key, opts);
if (!result.is_valid) {
    throw std::runtime_error("Activation failed: " + result.message);
}
```

Call `activate()` **once** per installation. Use `validate()` on every subsequent launch. If this device already activated successfully before and the server is now unreachable, `activate()` falls back to the cached result too.

---

## Product scoping

**Added 1.1.0:** validate/activate find a key purely by the key itself — by default, any active key belonging to your tenant validates successfully, regardless of which of your products it was actually issued for. If your app should only accept keys issued for *this* product, either check `result.product_id` yourself, or pass `expected_product_id` and let the server reject a mismatch for you (`result.error_code == "WrongProduct"`). Find your product's ID in the Admin panel under Products (or on a license's own detail page).

```cpp
// Option 1: pass expected_product_id and let the server reject a mismatch.
auto result = client.validate(license_key, /* version */ "", "11111111-1111-1111-1111-111111111111");
if (!result.is_valid && result.error_code == "WrongProduct") {
    std::cerr << "This key isn't valid for this product.\n";
}

// Same for activate(), via ActivateOptions:
permitcore::ActivateOptions opts;
opts.device_id           = "sha256-of-hardware-fingerprint";
opts.expected_product_id = "11111111-1111-1111-1111-111111111111";
auto activated = client.activate(license_key, opts);

// Option 2: check result.product_id yourself instead.
auto r = client.validate(license_key);
if (r.is_valid && r.product_id != "11111111-1111-1111-1111-111111111111") {
    std::cerr << "Valid key, but not for this product.\n";
}
```

---

## Meter (usage events)

```cpp
auto meter = client.meter(license_key, "export", 1);
if (meter.recorded) { ... }
```

`meter()` still throws `PermitException` on a network error — usage events are not cached, since re-sending a stale count on reconnect could double-count.

---

## Offline activation and grace — SDK 2 migration

Configure trusted tenant **ECDSA P-256 SPKI/base64 public keys** in your application before using
offline mode. Obtain `publicKey` from `GET /api/v1/{tenantSlug}/public-key` while connected to
your verified API origin, review it as the vendor, and distribute it in trusted application
configuration. It is public; the signing **private key must never ship to customers**. Do not
read trust keys from an editable license/cache file. Missing pins disable cached authorization;
online validation/activation continue to work. Registry publication and hosted release gates must be recorded separately from source
availability. Earlier 1.x cached-key/decoded-payload behavior is
not a secure substitute for this migration.

Signed grace tokens bind the exact license key SHA-256, the checked product (including the
requested covered bundle member), and optional normalized device ID. Offline activation and
node-locked validation also require signed evidence of an existing device activation. Validation
never allocates a seat. A removed device cannot refresh activation evidence; an already-issued
proof remains usable until its signed deadline. Provide the same configured device ID on every
launch when using custom device identities. IDs are trimmed and compared without case.

The client stores **only the original signed token** and re-verifies signature, version,
deadline and context on every cache read. Legacy `.permitcore_cache_*` and decoded offline files
are ignored. New filenames are `.permitcore_cache_v2_<full lowercase SHA-256 of license key>` and
`.permitcore_offline_v2_<full lowercase SHA-256 of normalized device ID>`. Choose a private,
application-specific cache directory. Defaults retain the platform SDK location: .NET local
application data; Python/Go home; Node/Java/C++/PHP system temp; Unity its configured directory
(or temp). Hardware seed generation retains its existing SDK behavior.

Manual offline helpers are **instance methods** using configured trust; they no longer accept a
public key argument. .NET helpers were static; Go helpers were package functions; C++ persisted
validation was static. Raw `VerifyOfflineToken` / `verifyOfflineToken` / `verify_offline_token`
and grace-verification primitives still accept an explicit key, without establishing its trust.
Pass the expected product for product pinning. Legacy original signed manual tokens can still
verify with a trusted key, but product-pinned use requires a newly issued token with `productId`.

Keep active and approved previous public keys in the configured list during deliberate rotation.
Removing a compromised pin requires an application/configuration update. Offline verification
cannot discover revocations, server-side device removal or payment changes while disconnected.
It does not stop local clock manipulation or application patching. Grace uses signed `validUntil`,
manual tokens use signed `expiresAt`; Store paid-through/payment-grace caps are not extended.
Online HTTP rejection remains authoritative; only network/5xx outages use grace fallback.

```cpp
permitcore::PermitClient client("https://api.permitcore.dev", 10, true,
    {trusted_tenant_public_key}, app_cache_directory, stable_device_id);
auto first = client.activate_offline(token, "", product_id);
auto later = client.validate_offline("", product_id);
auto online_or_grace = client.validate(license_key, "", product_id);
```

[Full SDK migration and offline setup](https://permitcore.dev/docs/offline-licensing).

## Error handling

`validate()` and `activate()` only throw `PermitException` when the server is unreachable and no cached fallback is available — in that case they return a result with `is_valid = false`, `message = "Cannot reach license server."`, and `is_offline = true` instead of throwing. `meter()` always throws `PermitException` on a network or HTTP failure.

---

## ValidateResult reference

| Field | Type | Description |
|---|---|---|
| `is_valid` | `bool` | True if the license is active and valid |
| `product_name` | `std::string` | Product the license belongs to |
| `remaining_activations` | `int` | Slots left before max activations is reached |
| `expires_at` | `std::string` | ISO 8601 expiry date, empty if perpetual |
| `features` | `std::vector<std::string>` | Feature flag list |
| `custom_fields` | `std::map<std::string, std::string>` | Arbitrary key/value metadata set on the license |
| `is_trial` | `bool` | True for trial licenses |
| `trial_days_remaining` | `int` | Days until trial expires |
| `node_locked` | `bool` | True if bound to a specific device |
| `offline_grace_days` | `int` | How many days the cache is valid |
| `min_version` / `max_version` | `std::string` | Version enforcement bounds |
| `vendor_warning` | `std::string` | Non-fatal message from the vendor |
| `message` | `std::string` | Reason when `is_valid = false` |
| `is_offline` | `bool` | True when result came from local cache |
| `offline_cache_token` | `std::string` | Signed `pc_grace_v1` token; empty unless an offline grace period is configured. Verified and cached automatically — see [Offline grace period](#offline-grace-period). |
| `error_code` | `std::string` | Stable, machine-readable failure reason (e.g. `"NotFound"`, `"SeatsExhausted"`, `"WrongProduct"`) — empty on success |
| `product_id` | `std::string` | The product this license actually belongs to. Always present when a license was found — see [Product scoping](#product-scoping). |

## Testing

`tests/test_vectors.cpp` runs this SDK's `verify_offline_token`/`verify_grace_cache_token`
against the shared cross-SDK protocol test-vector suite (`SDKs/test-vectors/vectors.json`,
CTO review F-27) that every PermitCore SDK verifies identically — fixed, pre-signed
`pc_offline_v1`/`pc_grace_v1` tokens covering a valid token, an expired one, a bad
signature, a tampered payload, a wrong prefix, and a malformed token. No test framework
is vendored; it's a small dependency-free executable that `ctest` runs by exit code.

It also covers [product scoping](#product-scoping): `PermitClient::build_validate_body`/
`build_activate_body` (the request-body-building logic `validate()`/`activate()` call
internally) correctly omit/include `expectedProductId`, and `PermitClient::parse_validate`
correctly parses `productId` and a `"WrongProduct"` `errorCode` out of a response — exercised
directly with no network I/O, since this SDK's `validate()`/`activate()` make real libcurl
calls with no injectable mock seam.

```bash
cmake -B build -DPERMITCORE_BUILD_HTTP_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## License

MIT

## Store subscription payment status (1.2.0)

Online validate/activate results include `paymentStatus` (`active`, `past_due`, `unpaid`,
`canceled`, or null/empty for other licenses) and `isInGracePeriod`. Use the language's normal
field naming (`PaymentStatus`/`IsInGracePeriod`, `payment_status`/`is_in_grace_period`, or
camelCase). Show a card-update notice for `past_due` or `unpaid` while `isValid` is true.
Paid renewals extend the same key to Stripe's paid billing-period end. Default payment grace is
14 days from paid-through, configurable in Store settings and overridable per license.
Access expires at the grace deadline; an ended subscription revokes the license.

Signed offline cache tokens are capped at paid-through plus grace and refreshed on successful
online validation after payment. An offline cached result cannot discover a payment-state change;
reconnect for current payment metadata. The signed deadline remains authoritative offline.
## Admin dashboard sessions

The Admin dashboard uses a server-enforced 30-minute inactivity timeout and a five-minute warning.
Interactive browser activity, including keyboard shortcuts consumed by help dialogs, renews that session; background JWT refresh keeps its existing deadline.
Concurrent Admin sign-ins preserve the winning session; if Sign In asks you to retry, sign in again.
SDK license validation, activation, floating seats, metering and API-key authentication retain their
documented behavior. See [Admin session help](https://permitcore.dev/docs/admin).

PermitCore website analytics excludes internal/test traffic; this does not change SDK requests,
responses, offline validation or license processing. See the [Cookie Policy](https://permitcore.dev/cookies).

Website activation reporting is isolated to production background jobs. An analytics queue
outage does not change a successful SDK license-validation response.

Project website: [PermitCore](https://permitcore.dev/) — public directory links, including
LaunchNest and ToolFame, are in its footer. [API and SDK documentation](https://permitcore.dev/docs).


Paddle credit-only subscription updates do not create or renew licenses or clear payment debt.
This server payment handling does not change any SDK API or wire format; all eight SDKs keep
the same entitlement behavior. See the [provider guide](https://permitcore.dev/docs/store#checkout-provider).


Admin payment settings show saved provider/mode and safe expandable event details. This does
not change SDK requests, responses, retries or entitlement behavior in any of the eight SDKs.
The [Store setup guide](https://permitcore.dev/docs/store#checkout-provider) explains configuration.

## HTTP failure handling — SDK 2.1.1

SDK 2.1.1 includes the earlier HTTP-authority fixes for validate/activate: a 4xx response
cannot return successful offline validation, even if a previously verified cache exists. Valid
server error codes are retained; empty, malformed or contradictory rejection bodies return
`HttpError`. A failed or interrupted rejection body does not erase a received HTTP status.
Network and 5xx unavailability can still use the existing cryptographically verified
cache within its signed deadline. Safe requests now use bounded retries as described below.

Check your registry for available versions; a source download and a published package are separate
distributions. Release acceptance and current availability are recorded in the public SDK documentation.
See [SDK availability and HTTP behavior](https://permitcore.dev/docs/sdks) for publication and environment acceptance; source availability is not a registry release.

The full HTTP QA option requires Python 3 only for its loopback fixture. The shipped C++ library
has no Python dependency. CI/release acceptance must enable this option; the HTTP probe invokes
the real libcurl SDK against the same shared rejection/success/transient vectors as all other SDKs.


## Floating sessions — SDK 2.1.1

SDK 2.1.1 includes the preceding HTTP-authority fixes and floating checkout,
heartbeat and release in all eight clients. Registry availability must be verified separately.

Methods: `checkout / heartbeat / try_checkin / checkin` (in that order). Checkout sends the license key and device ID, plus an
optional device name, in a POST body. Omit the device ID to use the SDK hardware fingerprint.
Heartbeat sends the session token in a POST body. Keep tokens private and release the seat when
your application finishes; floating operations never use the offline license cache.

Checkout/heartbeat return a session with success=false and no token/expiry on failure.
Network, HTTP and malformed-response failures use `RequestFailed`. A business denial preserves
its server error code, or uses `FloatingDenied` when none is supplied. Only a successful response
with credentials grants a session. Check success before using its token.

The new boolean release method confirms only HTTP 204. False means release was not confirmed;
it does not prove the server kept the seat. The existing void/Task checkin method is best effort
and does not throw on transport failure. An unconfirmed release relies on server session expiry;
never fabricate a local seat or treat a cache as floating authorization.

Shared floating vectors and real loopback connection failures are included in the SDK suite.
Heartbeat may retry network/5xx failures under the bounded policy below. Checkout and checkin are sent once.


## Device removal and usage reporting — SDK 2.1.1

`deactivate(tenantSlug, licenseKey, activationId)` confirms device removal only on HTTP 204.
The activation ID identifies an existing activation of this license; obtain it through the
customer portal/admin activation list. The key stays in the POST body. The SDK attempts to remove
that key's local signed grace-cache entry when removal is attempted. This does not revoke
independently issued offline-activation tokens or make offline revocation immediate.

False means removal was not confirmed. This key-only call respects Portal policy: an OTP- or
account-protected portal requires its customer-facing flow. The SDK does not request or bypass
OTP/account authentication automatically. Network/HTTP failure returns false; no automatic retry.

`try_meter` returns boolean confirmation of a recorded usage event. Supply the license key,
event name, integer quantity (default 1) and optional metadata object. Quantities <=0 normalize
to 1. Nested JSON values and explicitly empty metadata objects are preserved; omitted metadata
remains absent. Only a successful HTTP response with JSON `recorded: true` confirms recording;
malformed, missing or string boolean fields return false. No offline cache or automatic retries
are used. False does not prove the server did not record a request whose response was lost;
blind retries can duplicate billing usage.

C++ metadata is an optional JSON object string in `try_meter(key, event, quantity, meta_json)`; invalid JSON returns false. Legacy `meter()` retains its detailed MeterResult signature for compatibility.

## Transport configuration — SDK 2.1.1

Use `PermitClient(url, 10, true, trusted_keys, cache_path, device_id, 2)`; timeout is positive whole seconds.

Default timeout is 10 seconds per attempt. Safe calls use up to two retries (three attempts),
with 250ms then 500ms backoff; `maxRetries` (idiomatic spelling varies) accepts 0–5 and zero disables retries.
Only validate, nonce/public-key GET and floating heartbeat may retry network/5xx failures.
Floating checkout, activation POST, metering, deactivation and checkin are never replayed automatically.
Activation's separate nonce GET may retry. No HTTP 3xx/4xx or malformed successful response retries.
SDK-owned transports disable redirects; configure the final HTTPS API URL directly.

Validate/activate preserve server error codes. Unclassified rejection is `HttpError`;
malformed successful license/nonce evidence is `InvalidResponse`; exhausted network/5xx
unavailability without a verified cache is `RequestFailed`. Known rejection and malformed
successful evidence never consult cached authorization. This does not loosen SDK 2 trusted-key,
signature, deadline or license/product/device verification. Optional DTO/schema edges can differ
by runtime; the shared contract covers the documented core fields. A timeout applies per attempt,
not to the complete multi-request operation; Python uses socket I/O timeouts and Unity delegates
to its adapter.


### Online offline-token status check

The optional server verification call uses `POST /api/v1/offline/verify` without an Admin
session. SDK 2.1.1 accompanies the tenant-scoped API verification repair. Tracked revoked
tokens and compromised signing keys are rejected; valid vendor self-issued tokens need no
server record. Offline signature checks cannot discover later server revocation until the
application reconnects, and retain the signed expiry deadline.
