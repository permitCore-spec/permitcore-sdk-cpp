#pragma once
#include <string>
#include <cstdint>
#include <map>
#include <vector>
#include <optional>
#include <stdexcept>

namespace permitcore {

// ── Result types ─────────────────────────────────────────────────────────────

struct ValidateResult {
    // Case-insensitive feature lookup, matching the other SDK result helpers.
    bool has_feature(const std::string& feature) const;
    bool        is_valid             = false;
    std::string product_name;
    int         remaining_activations = 0;
    std::string expires_at;          // ISO 8601, empty if none
    std::string message;
    std::string vendor_warning;      // non-empty if vendor subscription is lapsing
    std::string payment_status;
    bool is_in_grace_period = false;
    std::vector<std::string> features;
    std::map<std::string, std::string> custom_fields;
    bool        is_trial             = false;
    int         trial_days_remaining = 0;
    bool        node_locked          = false;
    int         offline_grace_days   = 0;
    std::string min_version;
    std::string max_version;
    bool        is_offline           = false; // true when served from local cache (server unreachable)

    /**
     * [QA-040 fix] Stable, machine-readable failure reason (e.g. "NotFound", "SeatsExhausted",
     * "Expired") — empty on success. `message` stays free-text for display; use this for
     * programmatic branching instead, since message wording may change.
     */
    std::string error_code;

    /**
     * [Product-scoping] The product this license actually belongs to. Always present when a
     * license was found, regardless of whether you passed expected_product_id in
     * ActivateOptions/validate() — empty only when the key itself wasn't found. Compare this
     * yourself, or pass expected_product_id, to confirm a valid key belongs to the specific
     * product you expect.
     */
    std::string product_id;

    /**
     * ECDSA-signed `pc_grace_v1` offline grace-cache token from the server response
     * (empty unless the license has an offline grace period configured and this call
     * succeeded). validate()/activate() already verify and persist this automatically —
     * see PermitClient::verify_grace_cache_token. Not populated on results served from
     * cache (is_offline == true).
     */
    std::string offline_cache_token;
};

struct FloatingSession {
    bool success = false;
    std::string session_token;
    std::string expires_at;
    std::string message;
    std::string error_code;
};

struct CreditResult {
    bool allowed = false;
    std::int64_t remaining = 0, allowance_remaining = 0, top_up_remaining = 0;
    std::optional<std::string> period_ends_at;
    bool replayed = false;
    std::string error_code;
};

struct TopUpReferenceResult { std::string reference, expires_at, error_code; };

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
    std::string product_id;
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

/**
 * The verified contents of a `pc_grace_v1` offline grace-cache token (see
 * PermitClient::verify_grace_cache_token). Only meaningful when the enclosing
 * GraceCacheResult::is_valid is true (still populated, best-effort, on an expired
 * token so a caller can see what it was — but NOT on a malformed token or bad
 * signature, matching PermitCoreClient.cs's GraceCacheResult.Payload nullability).
 */
struct GraceCachePayload {
    std::string product_id;
    std::string license_key_sha256;
    std::optional<bool> device_activated;
    std::optional<bool> node_locked;
    int         version                = 1;
    std::string tenant_slug;
    std::string kid;                     // empty if none
    std::string license_key_hash;
    std::string device_id;               // empty if none
    bool        is_valid                = false; // the license's own validity, NOT token-verification success
    std::string product_name;            // empty if none
    std::vector<std::string> features;
    int         remaining_activations   = 0;
    std::string expires_at;              // ISO 8601, empty if none
    std::string issued_at;               // ISO 8601
    std::string valid_until;             // ISO 8601 — grace-cache expiry; checked by verify_grace_cache_token
};

/**
 * Result of verifying a `pc_grace_v1` offline grace-cache token (see
 * PermitClient::verify_grace_cache_token). is_valid here means "signature verified
 * and grace period not expired" — distinct from payload->is_valid, which is the
 * license's own validity at time of issuance.
 */
struct GraceCacheResult {
    bool        is_valid = false;
    std::string message;
    std::optional<GraceCachePayload> payload;
};

// ── Request types ─────────────────────────────────────────────────────────────

struct ActivateOptions {
    std::string device_id;    // hardware fingerprint; leave empty for non-node-locked licenses
    std::string device_name;  // human-readable label, e.g. "MacBook-Pro-M3"
    std::string version;      // your software version, e.g. "2.3.1"

    // [Product-scoping] Optional — when set, the server rejects (ValidateResult::error_code ==
    // "WrongProduct") unless this key belongs to that exact product; leave empty to skip this
    // check (any active key for the caller's tenant activates successfully regardless of which
    // product it was issued for).
    std::string expected_product_id;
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
 * Offline grace requires tenant public keys configured independently of cache files.
 * The cache stores only the original signed token and re-verifies it against configured
 * pins, deadline and license/product/device context on every read. Missing pins disable
 * cached authorization; online calls still work. Version-1 cache files are ignored.
 */
class PermitClient {
public:
    /**
     * @param base_url  API base URL, e.g. "https://api.yourapp.com"
     * @param timeout_s HTTP timeout in seconds (default: 10)
     * @param enable_offline_cache Cache successful results for the offline grace period (default: true)
     */
    explicit PermitClient(std::string base_url, long timeout_s = 10, bool enable_offline_cache = true,
        std::vector<std::string> trusted_public_keys = {}, std::string cache_directory = "", std::string device_id = "", int max_retries = 2);
    ~PermitClient();

    // Non-copyable, moveable
    PermitClient(const PermitClient&)            = delete;
    PermitClient& operator=(const PermitClient&) = delete;
    PermitClient(PermitClient&&)                 = default;
    PermitClient& operator=(PermitClient&&)      = default;

    /**
     * Validate a license key without consuming an activation seat.
     * @param expected_product_id [Product-scoping] Optional — when set, the server rejects
     * (result.error_code == "WrongProduct") unless this key belongs to that exact product;
     * without it, any active key for the caller's tenant validates successfully regardless of
     * which product it was issued for.
     */
    ValidateResult validate(const std::string& license_key,
                            const std::string& version = "",
                            const std::string& expected_product_id = "");

    /**
     * Activate a license key. Consumes one seat (or re-activates existing device).
     * Pass ActivateOptions::expected_product_id for the same product-scoping check documented
     * on validate()'s expected_product_id parameter.
     */
    ValidateResult activate(const std::string& license_key,
                            const ActivateOptions& opts = {});

    /**
     * Builds the JSON request body validate() sends to POST /api/v1/validate. A pure,
     * side-effect-free function — validate() itself just calls this — exposed so the
     * request-shape logic (including expected_product_id) can be unit-tested without a real
     * network call or a mock HTTP server. Not normally needed by SDK consumers directly.
     */
    static std::string build_validate_body(const std::string& license_key,
                                            const std::string& version,
                                            const std::string& expected_product_id);

    /**
     * Builds the JSON request body activate() sends to POST /api/v1/activate (same rationale
     * as build_validate_body). `nonce` is the single-use value fetched from GET /api/v1/nonce.
     */
    static std::string build_activate_body(const std::string& license_key,
                                            const ActivateOptions& opts,
                                            const std::string& nonce);

    /**
     * Parses a raw JSON response body from /api/v1/validate or /api/v1/activate into a
     * ValidateResult. validate()/activate() already call this internally — exposed publicly
     * (widened from private, backward compatible) so response-parsing (including the
     * product-scoping error_code/product_id fields) can be unit-tested without a real network
     * call or mock HTTP server.
     */
    static ValidateResult parse_validate(const std::string& json);

    /**
     * Report a usage event for metered billing.
     * @param event_name  e.g. "export", "api_call", "report"
     * @param quantity    number of units consumed (default: 1)
     */
    // Canonical boolean reporting. Optional metadata is a JSON object string; no retries/cache.
    bool try_meter(const std::string& license_key, const std::string& event_name,
                   int quantity = 1, const std::string& meta_json = "");

    // Compatibility method retaining its detailed result signature.
    MeterResult meter(const std::string& license_key,
                      const std::string& event_name,
                      int quantity = 1);

    // Online only. Consume belongs on a backend/dedicated server; never ship the API key.
    // Backend/dedicated server only. Never distribute a grant key with an application.
    CreditResult grant_credits(const std::string& license_key, std::int64_t amount, const std::string& idempotency_key, const std::string& api_key, const std::string& reason = "");
    CreditResult reverse_credit_grant(const std::string& license_key, const std::string& idempotency_key, const std::string& api_key);
    TopUpReferenceResult create_top_up_reference(const std::string& license_key, const std::string& api_key);
    CreditResult get_credit_balance(const std::string& license_key);
    CreditResult consume_credits(const std::string& license_key, std::int64_t amount,
        const std::string& idempotency_key, const std::string& api_key, const std::string& reason = "");

    // Floating credentials always travel in POST bodies, never URL paths or queries.
    // Key-only portal removal; OTP/account requirements are never bypassed.
    bool deactivate(const std::string& tenant_slug, const std::string& license_key,
                    const std::string& activation_id);

    FloatingSession checkout(const std::string& license_key, const std::string& device_id = "",
                             const std::string& device_name = "");
    FloatingSession heartbeat(const std::string& session_token);
    bool try_checkin(const std::string& session_token);
    void checkin(const std::string& session_token); // best effort; use try_checkin for confirmation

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
     * original signed token to local disk so a later validate_offline() call can re-check
     * it with zero network calls (e.g. on every app launch).
     */
    OfflineTokenResult activate_offline(const std::string& token,
                                        const std::string& device_id = "",
                                        const std::string& expected_product_id = "");

    /**
     * Re-checks a previously activate_offline()-persisted token against the local
     * clock and device id. No network call, no token needed.
     */
    OfflineTokenResult validate_offline(const std::string& device_id = "", const std::string& expected_product_id = "");

    /**
     * Thin online wrapper around POST /api/v1/offline/verify — lets the server
     * additionally check token revocation status, which is impossible to verify
     * purely locally. Not required for offline use.
     */
    OfflineTokenResult verify_offline_online(const std::string& token);

    // ── Offline grace-period cache tokens ────────────────────────────────
    //
    // Server-side signs a `pc_grace_v1.<base64url(payload)>.<base64url(sig)>` token
    // (ECDSA P-256, SHA-256, IEEE P1363 raw r||s — same convention as pc_offline_v1
    // above) inside validate()/activate() responses whenever the license has an
    // offline grace period configured. validate()/activate() already verify and
    // persist this automatically; verify_grace_cache_token is exposed for custom
    // integrations that want to manage their own cache around the same primitive.

    /**
     * Verifies a pc_grace_v1 offline grace-cache token entirely locally — no network
     * I/O. Never throws: malformed input, an invalid signature, or an expired grace
     * period all just produce a result with is_valid = false and a message.
     */
    static GraceCacheResult verify_grace_cache_token(const std::string& token,
                                                      const std::string& public_key_base64);

    // ── Hardware ID ───────────────────────────────────────────────────────
    //
    // Generates a stable hardware fingerprint (SHA-256 of machine identifiers) — same
    // approach as the .NET/Node/Python/PHP SDKs: hostname + OS + a stable per-machine seed
    // file, hashed together. Used when no per-call or configured device ID is supplied.
    // Hardware seed generation retains its existing platform-specific location.
    static std::string get_hardware_id();

private:
    std::string base_url_;
    long        timeout_s_;
    int max_retries_;
    bool        enable_offline_cache_;
    std::vector<std::string> trusted_public_keys_;
    std::string cache_directory_;
    std::string device_id_;
    std::string effective_device_id(const std::string& requested = "");
    static std::string proof_hash(const std::string& value);
    std::optional<GraceCachePayload> trusted_grace_token(const std::string& token, const std::string& key, const std::string& device_id, const std::string& product_id, bool activation);
    OfflineTokenResult trusted_offline_token(const std::string& token, const std::string& device_id, const std::string& product_id);

    std::string http_request(const std::string& url, const std::string* body, long* status_code, const std::string& api_key = "");
    CreditResult credit_request(const std::string& path, const std::string* body, const std::string& api_key = "");
    std::string http_get(const std::string& url);
    std::string http_post(const std::string& url, const std::string& body, long* status_code = nullptr);

    static std::string url_encode(const std::string& s);
    static MeterResult    parse_meter(const std::string& json);
    static std::string    get_json_string(const std::string& json, const std::string& key);
    static bool           get_json_bool(const std::string& json, const std::string& key);
    static int            get_json_int(const std::string& json, const std::string& key);
    static std::vector<std::string>            get_json_string_array(const std::string& json, const std::string& key);
    static std::map<std::string, std::string>  get_json_string_map(const std::string& json, const std::string& key);

    // Signed grace cache: configured trust only, no cached key or decoded-payload trust.
    void save_to_cache(const std::string& license_key, const ValidateResult& result, const std::string& device_id, const std::string& product_id, bool activation);
    std::optional<ValidateResult> load_from_cache(const std::string& license_key, const std::string& device_id, const std::string& product_id, bool activation);
    std::string cache_path(const std::string& license_key);

    // Grace-cache token internals (need access to the private JSON helpers above)
    static GraceCachePayload   populate_grace_payload(const std::string& json);

    // Offline token internals (need access to the private JSON helpers above)
    static void        populate_offline_payload(OfflineTokenResult& r, const std::string& json);
    std::string offline_cache_path(const std::string& device_id);
};

} // namespace permitcore
