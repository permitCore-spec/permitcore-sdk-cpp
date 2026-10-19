# PermitCore C++ SDK

Official C++ client for [PermitCore](https://permitcore.dev) license management.

**Requirements:** C++17, libcurl and OpenSSL (`libssl`/`libcrypto`) at link time. OpenSSL is very likely already linked in transitively via libcurl's own TLS backend on most systems, but it's declared as an explicit, direct dependency here (used for offline activation token verification — see below) rather than relied on accidentally.

On Debian/Ubuntu:

```bash
apt-get install libcurl4-openssl-dev libssl-dev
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

## Offline grace period

When a license has an offline grace period configured, every successful `validate()`/`activate()` response includes a server-signed `pc_grace_v1` token (`result.offline_cache_token`, ECDSA P-256/SHA-256, IEEE P1363 — same convention as the `pc_offline_v1` tokens below). The SDK fetches the tenant's public key from `GET /api/v1/{tenantSlug}/public-key`, verifies the token, and — only if it verifies — persists `{token, publicKey}` to a local temp file. If a later call cannot reach the server, the cache is re-verified **locally, no network call**, and the result is returned instead — check `result.is_offline`:

```cpp
auto result = client.validate(license_key);

if (!result.is_valid) {
    std::cerr << "License invalid: " << result.message << "\n";
    return;
}

if (result.is_offline) {
    show_notice("Running in offline mode. Connect to the internet to refresh your license.");
}
```

The cache is stored in the OS temp directory (`%TEMP%` on Windows, `$TMPDIR`/`/tmp` on POSIX) as `.permitcore_cache_<hash>`. Because it's signed, hand-editing or copying the file to another machine doesn't grant access — it just fails ECDSA verification and the SDK falls through to "cannot reach license server." It expires once the token's grace period (`validUntil`) has elapsed. Any failure while fetching the public key, verifying, or persisting is silent and never blocks the normal online flow — see `PermitClient::verify_grace_cache_token` for the underlying primitive if you want to build a custom cache around it.

Disable it via the constructor:

```cpp
permitcore::PermitClient client("https://your-instance.com", /* timeout_s */ 10, /* enable_offline_cache */ false);
```

---

## Offline activation tokens

For apps that need to prove a license is valid with **zero network calls** (e.g. air-gapped
environments), the server can issue a signed `pc_offline_v1` offline activation token
(ECDSA P-256 / SHA-256). These four methods verify and manage that token entirely on the
client:

```cpp
// Fetch once from GET /api/v1/{tenantSlug}/public-key and keep alongside your app.
std::string public_key_base64 = "...";

// Verify a token locally — no network I/O, never throws.
auto result = client.verify_offline_token(token, public_key_base64);
if (result.is_valid) {
    std::cout << "Product: " << result.product_name << ", expires " << result.expires_at << "\n";
}

// Verify + bind to this device, persisting the result to local disk.
auto activated = client.activate_offline(token, public_key_base64, device_id);

// Later (e.g. every app launch): re-check the persisted activation, no token needed.
auto revalidated = client.validate_offline(device_id);

// Optional: ask the server to additionally check revocation status (requires network).
auto online = client.verify_offline_online(token);
```

- `verify_offline_token(token, public_key_base64)` — `static`. Splits the token, verifies
  the ECDSA signature (raw IEEE P1363 r||s format, not DER) over the base64url payload
  string, decodes and parses the payload JSON, and rejects it if `expires_at` is in the
  past. Never throws — malformed input, a bad signature, or an expired token all just
  produce `is_valid = false` with a `message`.
- `activate_offline(token, public_key_base64, device_id)` — calls `verify_offline_token`,
  case-insensitively checks the token's `device_id` against yours, and on success writes
  the verified payload to `.permitcore_offline_<hash>` in the OS temp directory (same
  convention as the grace-period cache, distinct filename prefix).
- `validate_offline(device_id)` — `static`. Reads that persisted file back (no network,
  no token required) and re-checks device id + expiry against the current clock.
- `verify_offline_online(token)` — thin wrapper around `POST /api/v1/offline/verify` for
  apps that do have connectivity and want the server to also check token revocation,
  which is impossible to determine purely locally. Returns only `is_valid`/`message`.

### OfflineTokenResult reference

| Field | Type | Description |
|---|---|---|
| `is_valid` | `bool` | True if the token verified, matched the device, and hasn't expired |
| `message` | `std::string` | Human-readable reason/status |
| `token_id` | `std::string` | Token's own id (for revocation checks) |
| `tenant_slug` / `tenant_id` | `std::string` | Issuing tenant |
| `license_id` | `std::string` | License the token was issued for |
| `license_key_hash` | `std::string` | SHA-256 of the plaintext license key |
| `device_id` / `device_name` | `std::string` | Device the token is bound to |
| `product_name` | `std::string` | Product name |
| `max_activations` | `int` | Max activations at time of issuance |
| `issued_at` / `expires_at` | `std::string` | ISO 8601 timestamps |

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
cmake -B build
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