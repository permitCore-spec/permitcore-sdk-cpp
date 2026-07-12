# PermitCore C++ SDK

Official C++ client for [PermitCore](https://permitcore.net) license management.

**Requirements:** C++17, libcurl (link-time dependency)

---

## Installation

CMake:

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

`validate()` sends the key as a `POST` body (never in the URL) and never consumes an activation slot. On a network failure it falls back to the local disk cache automatically, as long as the license has `offline_grace_days` configured — it only throws `PermitException` when the server is unreachable **and** no usable cache exists.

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

## Meter (usage events)

```cpp
auto meter = client.meter(license_key, "export", 1);
if (meter.recorded) { ... }
```

`meter()` still throws `PermitException` on a network error — usage events are not cached, since re-sending a stale count on reconnect could double-count.

---

## Offline grace period

When `offline_grace_days` is set on the license, every successful `validate()`/`activate()` result is cached locally. If a later call cannot reach the server, the cached result is returned instead — check `result.is_offline`:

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

The cache is stored in the OS temp directory (`%TEMP%` on Windows, `$TMPDIR`/`/tmp` on POSIX) as `.permitcore_cache_<hash>`. It expires once `offline_grace_days` has elapsed since the last successful check.

Disable it via the constructor:

```cpp
permitcore::PermitClient client("https://your-instance.com", /* timeout_s */ 10, /* enable_offline_cache */ false);
```

---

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
| `is_trial` | `bool` | True for trial licenses |
| `trial_days_remaining` | `int` | Days until trial expires |
| `node_locked` | `bool` | True if bound to a specific device |
| `offline_grace_days` | `int` | How many days the cache is valid |
| `min_version` / `max_version` | `std::string` | Version enforcement bounds |
| `vendor_warning` | `std::string` | Non-fatal message from the vendor |
| `message` | `std::string` | Reason when `is_valid = false` |
| `is_offline` | `bool` | True when result came from local cache |

## License

MIT
