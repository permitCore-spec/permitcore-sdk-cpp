#pragma once
#include <string>
#include <map>
#include <vector>
#include <optional>
#include <stdexcept>

namespace permitcore {

// ── Result types ─────────────────────────────────────────────────────────────

struct ValidateResult {
    bool        is_valid             = false;
    std::string product_name;
    int         remaining_activations = 0;
    std::string expires_at;          // ISO 8601, empty if none
    std::string message;
    std::string vendor_warning;      // non-empty if vendor subscription is lapsing
    std::vector<std::string> features;
    std::map<std::string, std::string> custom_fields;
    bool        is_trial             = false;
    int         trial_days_remaining = 0;
    bool        node_locked          = false;
    int         offline_grace_days   = 0;
    std::string min_version;
    std::string max_version;
    bool        is_offline           = false; // true when served from local cache (server unreachable)
};

struct MeterResult {
    bool        recorded = false;
    std::string message;
};

/**
 * Result of verifying/loading a `pc_offline_v1` offline activation token (see
 * PermitClient::verify_offline_token). When is_valid is false, only `message` is
 * meaningful — the other fields may be empty/default even if the token was well-formed
 * (e.g. an expired token still fails, deliberately, without asserting its own payload).
 */
struct OfflineTokenResult {
    bool        is_valid   = false;
    std::string message;
    std::string token_id;
    std::string tenant_slug;
    std::string tenant_id;
    std::string license_id;
    std::string license_key_hash;
    std::string device_id;
    std::string device_name;      // empty if the token has none
    std::string product_name;
    int         max_activations = 0;
    std::string issued_at;        // ISO 8601
    std::string expires_at;       // ISO 8601
};

// ── Request types ─────────────────────────────────────────────────────────────

struct ActivateOptions {
    std::string device_id;    // hardware fingerprint; leave empty for non-node-locked licenses
    std::string device_name;  // human-readable label, e.g. "MacBook-Pro-M3"
    std::string version;      // your software version, e.g. "2.3.1"
};

// ── Exception ─────────────────────────────────────────────────────────────────

class PermitException : public std::runtime_error {
public:
    explicit PermitException(const std::string& msg) : std::runtime_error(msg) {}
};

// ── Client ────────────────────────────────────────────────────────────────────

/**
 * PermitCore C++ SDK client.
 *
 * Requires libcurl at link time. Thread-safe after construction.
 *
 * Usage:
 *   permitcore::PermitClient client("https://api.yourapp.com");
 *   auto result = client.validate("PERMIT-XXXX-XXXX-XXXX-XXXX");
 *   if (result.is_valid) { ... }
 *
 * Offline grace period: when a license's offline_grace_days is set, successful
 * validate/activate results are cached to a local temp file. If a later call
 * cannot reach the server, the cached result is returned instead (is_offline
 * is true) until the grace period expires. Disable via enable_offline_cache.
 */
class PermitClient {
public:
    /**
     * @param base_url  API base URL, e.g. "https://api.yourapp.com"
     * @param timeout_s HTTP timeout in seconds (default: 10)
     * @param enable_offline_cache Cache successful results for the offline grace period (default: true)
     */
    explicit PermitClient(std::string base_url, long timeout_s = 10, bool enable_offline_cache = true);
    ~PermitClient();

    // Non-copyable, moveable
    PermitClient(const PermitClient&)            = delete;
    PermitClient& operator=(const PermitClient&) = delete;
    PermitClient(PermitClient&&)                 = default;
    PermitClient& operator=(PermitClient&&)      = default;

    /**
     * Validate a license key without consuming an activation seat.
     */
    ValidateResult validate(const std::string& license_key,
                            const std::string& version = "");

    /**
     * Activate a license key. Consumes one seat (or re-activates existing device).
     */
    ValidateResult activate(const std::string& license_key,
                            const ActivateOptions& opts = {});

    /**
     * Report a usage event for metered billing.
     * @param event_name  e.g. "export", "api_call", "report"
     * @param quantity    number of units consumed (default: 1)
     */
    MeterResult meter(const std::string& license_key,
                      const std::string& event_name,
                      int quantity = 1);

    // ── Offline activation tokens ────────────────────────────────────────
    //
    // Server-side signs a `pc_offline_v1.<base64url(payload)>.<base64url(sig)>` token
    // (ECDSA P-256, SHA-256, IEEE P1363 raw r||s signature — see
    // PermitCore.Infrastructure.Services.OfflineActivationService) so an app can prove
    // a license is valid with zero network calls. `publicKeyBase64` is the tenant's
    // SPKI DER public key, base64-encoded, as returned by
    // GET /api/v1/{tenantSlug}/public-key.

    /**
     * Verifies an offline activation token entirely locally — no network I/O. Never
     * throws: malformed input, an invalid signature, or an expired token all just
     * produce a result with is_valid = false and a human-readable message.
     */
    static OfflineTokenResult verify_offline_token(const std::string& token,
                                                     const std::string& public_key_base64);

    /**
     * Verifies an offline token (see verify_offline_token), additionally confirms it
     * was issued for `device_id` (case-insensitive), and on success persists the
     * verified payload to local disk so a later validate_offline() call can re-check
     * it with zero network calls (e.g. on every app launch).
     */
    OfflineTokenResult activate_offline(const std::string& token,
                                        const std::string& public_key_base64,
                                        const std::string& device_id);

    /**
     * Re-checks a previously activate_offline()-persisted token against the local
     * clock and device id. No network call, no token needed.
     */
    static OfflineTokenResult validate_offline(const std::string& device_id);

    /**
     * Thin online wrapper around POST /api/v1/offline/verify — lets the server
     * additionally check token revocation status, which is impossible to verify
     * purely locally. Not required for offline use.
     */
    OfflineTokenResult verify_offline_online(const std::string& token);

private:
    std::string base_url_;
    long        timeout_s_;
    bool        enable_offline_cache_;

    std::string http_get(const std::string& url);
    std::string http_post(const std::string& url, const std::string& body);

    static std::string url_encode(const std::string& s);
    static ValidateResult parse_validate(const std::string& json);
    static MeterResult    parse_meter(const std::string& json);
    static std::string    get_json_string(const std::string& json, const std::string& key);
    static bool           get_json_bool(const std::string& json, const std::string& key);
    static int            get_json_int(const std::string& json, const std::string& key);
    static std::vector<std::string>            get_json_string_array(const std::string& json, const std::string& key);
    static std::map<std::string, std::string>  get_json_string_map(const std::string& json, const std::string& key);

    // Offline grace-period cache
    void        save_to_cache(const std::string& license_key, const ValidateResult& result);
    std::optional<ValidateResult> load_from_cache(const std::string& license_key);
    static std::string cache_path(const std::string& license_key);
    static std::string serialize_validate(const ValidateResult& r);

    // Offline token internals (need access to the private JSON helpers above)
    static void        populate_offline_payload(OfflineTokenResult& r, const std::string& json);
    static std::string serialize_offline_payload(const OfflineTokenResult& r);
    static std::string offline_cache_path(const std::string& device_id);
};

} // namespace permitcore
