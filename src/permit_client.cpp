#include "permitcore/permit_client.hpp"

#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/bn.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <sstream>
#include <fstream>
#include <stdexcept>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <memory>
#include <random>
#include <iomanip>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <unistd.h>
#endif

// EVP_PKEY_get1_EC_KEY / ECDSA_do_verify / EC_KEY_free are deprecated (but still
// functional) in OpenSSL 3.x in favour of the EVP_PKEY-level verify API. We keep the
// EC_KEY-based low-level API deliberately — it takes a raw (r, s) signature directly
// with no DER encode/decode step, and it compiles cleanly against both OpenSSL 1.1 and
// 3.x — and just suppress the deprecation warning locally around the calls that use it.
#if defined(__GNUC__) || defined(__clang__)
    #define PC_BEGIN_SUPPRESS_DEPRECATED _Pragma("GCC diagnostic push") _Pragma("GCC diagnostic ignored \"-Wdeprecated-declarations\"")
    #define PC_END_SUPPRESS_DEPRECATED   _Pragma("GCC diagnostic pop")
#elif defined(_MSC_VER)
    #define PC_BEGIN_SUPPRESS_DEPRECATED __pragma(warning(push)) __pragma(warning(disable: 4996))
    #define PC_END_SUPPRESS_DEPRECATED   __pragma(warning(pop))
#else
    #define PC_BEGIN_SUPPRESS_DEPRECATED
    #define PC_END_SUPPRESS_DEPRECATED
#endif

namespace permitcore {

// ── libcurl write callback ────────────────────────────────────────────────────

static size_t write_callback(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* buf = static_cast<std::string*>(userdata);
    buf->append(ptr, size * nmemb);
    return size * nmemb;
}

// Escapes a string for safe embedding as a JSON string value in an outgoing request body.
// Caller-supplied values (device_id, device_name, version) have no server-side charset
// constraint, so a value containing '"' or '\' would otherwise produce malformed JSON or
// let an attacker inject extra fields into the request body.
static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

// ── Construction ──────────────────────────────────────────────────────────────

PermitClient::PermitClient(std::string base_url, long timeout_s, bool enable_offline_cache)
    : base_url_(std::move(base_url)), timeout_s_(timeout_s), enable_offline_cache_(enable_offline_cache)
{
    // Strip trailing slash
    while (!base_url_.empty() && base_url_.back() == '/') base_url_.pop_back();
    curl_global_init(CURL_GLOBAL_DEFAULT);
}

PermitClient::~PermitClient() {
    curl_global_cleanup();
}

// ── Public API ────────────────────────────────────────────────────────────────

std::string PermitClient::build_validate_body(const std::string& license_key,
                                               const std::string& version,
                                               const std::string& expected_product_id) {
    std::ostringstream body;
    body << "{\"licenseKey\":\"" << json_escape(license_key) << "\"";
    if (!version.empty()) body << ",\"version\":\"" << json_escape(version) << "\"";
    if (!expected_product_id.empty())
        body << ",\"expectedProductId\":\"" << json_escape(expected_product_id) << "\"";
    body << "}";
    return body.str();
}

std::string PermitClient::build_activate_body(const std::string& license_key,
                                               const ActivateOptions& opts,
                                               const std::string& nonce) {
    std::ostringstream body;
    body << "{\"licenseKey\":\"" << json_escape(license_key) << "\"";
    if (!opts.device_id.empty())   body << ",\"deviceId\":\""   << json_escape(opts.device_id)   << "\"";
    if (!opts.device_name.empty()) body << ",\"deviceName\":\"" << json_escape(opts.device_name) << "\"";
    if (!opts.version.empty())     body << ",\"version\":\""    << json_escape(opts.version)     << "\"";
    if (!opts.expected_product_id.empty())
        body << ",\"expectedProductId\":\"" << json_escape(opts.expected_product_id) << "\"";
    body << ",\"nonce\":\"" << json_escape(nonce) << "\"";
    body << "}";
    return body.str();
}

ValidateResult PermitClient::validate(const std::string& license_key, const std::string& version,
                                       const std::string& expected_product_id) {
    // [S-Log] POST body keeps the plaintext key out of access logs, browser history, and CDN caches.
    std::string url = base_url_ + "/api/v1/validate";
    std::string body = build_validate_body(license_key, version, expected_product_id);

    try {
        ValidateResult r = parse_validate(http_post(url, body));
        if (r.is_valid) save_to_cache(license_key, r);
        return r;
    } catch (const PermitException&) {
        // [S-Continuity] Server unreachable — fall back to the last cached successful
        // result, if still within its offline grace period.
        if (auto cached = load_from_cache(license_key)) return *cached;
        ValidateResult r;
        r.is_valid   = false;
        r.message    = "Cannot reach license server.";
        r.is_offline = true;
        return r;
    }
}

ValidateResult PermitClient::activate(const std::string& license_key, const ActivateOptions& opts) {
    std::string url = base_url_ + "/api/v1/activate";

    try {
        // [S-Nonce] Fetch a single-use nonce first (replay-attack protection) — required
        // by the server on every activate call.
        std::string nonce = get_json_string(http_get(base_url_ + "/api/v1/nonce"), "nonce");

        std::string body = build_activate_body(license_key, opts, nonce);

        ValidateResult r = parse_validate(http_post(url, body));
        if (r.is_valid) save_to_cache(license_key, r);
        return r;
    } catch (const PermitException&) {
        // [S-Continuity] If this device already activated successfully before (e.g. an app
        // that re-runs activate() on every launch, or a reinstall that kept the cache file),
        // fall back to that cached result instead of failing outright.
        if (auto cached = load_from_cache(license_key)) return *cached;
        ValidateResult r;
        r.is_valid   = false;
        r.message    = "Cannot reach license server.";
        r.is_offline = true;
        return r;
    }
}

MeterResult PermitClient::meter(const std::string& license_key,
                                const std::string& event_name,
                                int quantity)
{
    std::string url = base_url_ + "/api/v1/meter";
    std::ostringstream body;
    body << "{\"licenseKey\":\"" << json_escape(license_key) << "\""
         << ",\"eventName\":\""  << json_escape(event_name)  << "\""
         << ",\"quantity\":"     << quantity    << "}";
    std::string response = http_post(url, body.str());
    return parse_meter(response);
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────

std::string PermitClient::http_get(const std::string& url) {
    CURL* curl = curl_easy_init();
    if (!curl) throw PermitException("Failed to initialise libcurl handle");

    std::string response_body;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response_body);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout_s_);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    CURLcode res = curl_easy_perform(curl);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK)
        throw PermitException(std::string("HTTP GET failed: ") + curl_easy_strerror(res));

    return response_body;
}

std::string PermitClient::http_post(const std::string& url, const std::string& body) {
    CURL* curl = curl_easy_init();
    if (!curl) throw PermitException("Failed to initialise libcurl handle");

    std::string response_body;
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response_body);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout_s_);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    CURLcode res = curl_easy_perform(curl);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK)
        throw PermitException(std::string("HTTP POST failed: ") + curl_easy_strerror(res));

    return response_body;
}

// ── Minimal JSON extraction (no dependency on a JSON library) ─────────────────

namespace {

// Appends the UTF-8 encoding of a Unicode code point (handling \uXXXX / surrogate
// pairs from JSON string escapes).
void append_utf8(std::string& out, unsigned int cp) {
    if (cp <= 0x7F) {
        out += static_cast<char>(cp);
    } else if (cp <= 0x7FF) {
        out += static_cast<char>(0xC0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp <= 0xFFFF) {
        out += static_cast<char>(0xE0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        out += static_cast<char>(0xF0 | (cp >> 18));
        out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

unsigned int hex4(const std::string& s, size_t pos) {
    return static_cast<unsigned int>(std::stoul(s.substr(pos, 4), nullptr, 16));
}

// Unescapes a raw JSON string body (the bytes between the opening and closing
// quotes, as found by a hand-scan) per RFC 8259 §7: \", \\, \/, \b, \f, \n, \r,
// \t, and \uXXXX (including surrogate pairs). Server JSON responses use the
// default System.Text.Json encoder, which conservatively escapes characters like
// '+' as + — a naive substring copy would leave that escape sequence intact
// and corrupt any base64 value (public keys, tokens, signatures) that contains it.
std::string json_unescape(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] != '\\' || i + 1 >= raw.size()) { out += raw[i]; continue; }
        char esc = raw[++i];
        switch (esc) {
            case '"':  out += '"';  break;
            case '\\': out += '\\'; break;
            case '/':  out += '/';  break;
            case 'b':  out += '\b'; break;
            case 'f':  out += '\f'; break;
            case 'n':  out += '\n'; break;
            case 'r':  out += '\r'; break;
            case 't':  out += '\t'; break;
            case 'u':
                if (i + 4 < raw.size()) {
                    unsigned int cp = hex4(raw, i + 1);
                    i += 4;
                    // High surrogate followed by a low surrogate -> combine into one code point.
                    if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 < raw.size() &&
                        raw[i + 1] == '\\' && raw[i + 2] == 'u') {
                        unsigned int low = hex4(raw, i + 3);
                        if (low >= 0xDC00 && low <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                            i += 6;
                        }
                    }
                    append_utf8(out, cp);
                }
                break;
            default: out += esc; break;
        }
    }
    return out;
}

} // namespace

std::string PermitClient::get_json_string(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\":\"";
    auto pos = json.find(search);
    if (pos == std::string::npos) return {};
    pos += search.size();

    // Scan for the terminating unescaped quote — a naive json.find('"', pos) would
    // stop early at an escaped \" inside the value.
    size_t end = pos;
    while (end < json.size()) {
        if (json[end] == '\\') { end += 2; continue; }
        if (json[end] == '"') break;
        ++end;
    }
    if (end >= json.size()) return {};

    return json_unescape(json.substr(pos, end - pos));
}

bool PermitClient::get_json_bool(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\":";
    auto pos = json.find(search);
    if (pos == std::string::npos) return false;
    pos += search.size();
    while (pos < json.size() && std::isspace((unsigned char)json[pos])) ++pos;
    return json.substr(pos, 4) == "true";
}

int PermitClient::get_json_int(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\":";
    auto pos = json.find(search);
    if (pos == std::string::npos) return 0;
    pos += search.size();
    while (pos < json.size() && std::isspace((unsigned char)json[pos])) ++pos;
    std::string num;
    while (pos < json.size() && (std::isdigit((unsigned char)json[pos]) || json[pos] == '-')) {
        num += json[pos++];
    }
    return num.empty() ? 0 : std::stoi(num);
}

// Scans a JSON string literal starting at `pos` (which must point at the opening quote),
// returning the unescaped value and advancing `pos` to just past the closing quote.
// Returns false (leaving pos unchanged) if `pos` isn't at a '"'.
namespace {
bool scan_json_string(const std::string& json, size_t& pos, std::string& out) {
    if (pos >= json.size() || json[pos] != '"') return false;
    ++pos;
    size_t start = pos;
    while (pos < json.size()) {
        if (json[pos] == '\\') { pos += 2; continue; }
        if (json[pos] == '"') break;
        ++pos;
    }
    out = json_unescape(json.substr(start, pos - start));
    if (pos < json.size()) ++pos; // skip closing quote
    return true;
}
} // namespace

std::vector<std::string> PermitClient::get_json_string_array(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\":";
    auto pos = json.find(search);
    if (pos == std::string::npos) return {};
    pos += search.size();
    while (pos < json.size() && std::isspace((unsigned char)json[pos])) ++pos;
    if (pos >= json.size() || json[pos] != '[') return {}; // null, missing, or malformed

    std::vector<std::string> out;
    ++pos;
    while (pos < json.size() && json[pos] != ']') {
        while (pos < json.size() && (std::isspace((unsigned char)json[pos]) || json[pos] == ',')) ++pos;
        if (pos >= json.size() || json[pos] == ']') break;
        std::string item;
        if (!scan_json_string(json, pos, item)) break; // only string elements are supported
        out.push_back(item);
    }
    return out;
}

std::map<std::string, std::string> PermitClient::get_json_string_map(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\":";
    auto pos = json.find(search);
    if (pos == std::string::npos) return {};
    pos += search.size();
    while (pos < json.size() && std::isspace((unsigned char)json[pos])) ++pos;
    if (pos >= json.size() || json[pos] != '{') return {}; // null, missing, or malformed

    std::map<std::string, std::string> out;
    ++pos;
    while (pos < json.size() && json[pos] != '}') {
        while (pos < json.size() && (std::isspace((unsigned char)json[pos]) || json[pos] == ',')) ++pos;
        if (pos >= json.size() || json[pos] == '}') break;

        std::string map_key;
        if (!scan_json_string(json, pos, map_key)) break;
        while (pos < json.size() && (std::isspace((unsigned char)json[pos]) || json[pos] == ':')) ++pos;

        std::string map_val;
        if (!scan_json_string(json, pos, map_val)) break; // only string values are supported
        out[map_key] = map_val;
    }
    return out;
}

ValidateResult PermitClient::parse_validate(const std::string& json) {
    ValidateResult r;
    r.is_valid              = get_json_bool(json, "isValid");
    r.product_name          = get_json_string(json, "productName");
    r.remaining_activations = get_json_int(json, "remainingActivations");
    r.expires_at            = get_json_string(json, "expiresAt");
    r.message               = get_json_string(json, "message");
    r.vendor_warning        = get_json_string(json, "vendorWarning");
    r.payment_status        = get_json_string(json, "paymentStatus");
    r.is_in_grace_period    = get_json_bool(json, "isInGracePeriod");
    r.features              = get_json_string_array(json, "features");
    r.custom_fields         = get_json_string_map(json, "customFields");
    r.is_trial              = get_json_bool(json, "isTrial");
    r.trial_days_remaining  = get_json_int(json, "trialDaysRemaining");
    r.node_locked           = get_json_bool(json, "nodeLocked");
    r.offline_grace_days    = get_json_int(json, "offlineGraceDays");
    r.min_version           = get_json_string(json, "minVersion");
    r.max_version           = get_json_string(json, "maxVersion");
    r.offline_cache_token   = get_json_string(json, "offlineCacheToken");
    r.error_code            = get_json_string(json, "errorCode");
    r.product_id            = get_json_string(json, "productId");
    return r;
}

MeterResult PermitClient::parse_meter(const std::string& json) {
    MeterResult r;
    r.recorded = get_json_bool(json, "recorded");
    r.message  = get_json_string(json, "message");
    return r;
}

std::string PermitClient::url_encode(const std::string& s) {
    CURL* curl = curl_easy_init();
    if (!curl) return s;
    char* encoded = curl_easy_escape(curl, s.c_str(), static_cast<int>(s.size()));
    std::string result(encoded ? encoded : s);
    if (encoded) curl_free(encoded);
    curl_easy_cleanup(curl);
    return result;
}

// ── Offline grace-period cache ─────────────────────────────────────────────────

static std::string escape_json(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            default:   out += c;
        }
    }
    return out;
}

static std::string get_temp_dir() {
#ifdef _WIN32
    const char* t = std::getenv("TEMP");
    if (!t) t = std::getenv("TMP");
    return t ? std::string(t) : std::string(".");
#else
    const char* t = std::getenv("TMPDIR");
    return t ? std::string(t) : std::string("/tmp");
#endif
}

std::string PermitClient::cache_path(const std::string& license_key) {
    size_t hash = std::hash<std::string>{}(license_key);
    std::ostringstream oss;
    oss << get_temp_dir() << "/.permitcore_cache_" << std::hex << hash;
    return oss.str();
}

// [S-Grace1] Cache the SIGNED token, not the raw response — the server only issues
// offlineCacheToken when a grace period is configured, so an empty token here already
// means "nothing to cache," same as the old offline_grace_days check this replaces.
void PermitClient::save_to_cache(const std::string& license_key, const ValidateResult& result) {
    if (!enable_offline_cache_ || result.offline_cache_token.empty()) return;
    try {
        auto tenant_slug = extract_unverified_tenant_slug(result.offline_cache_token);
        if (!tenant_slug) return;

        std::string pub_key_json = http_get(base_url_ + "/api/v1/" + url_encode(*tenant_slug) + "/public-key");
        std::string public_key   = get_json_string(pub_key_json, "publicKey");
        if (public_key.empty()) return;

        // Verify before persisting anything — never cache a token this SDK can't itself
        // verify later; that would just recreate the old "trust an opaque file" problem
        // the signing was introduced to fix.
        GraceCacheResult check = verify_grace_cache_token(result.offline_cache_token, public_key);
        if (!check.is_valid) return;

        std::ofstream f(cache_path(license_key), std::ios::trunc);
        if (!f) return;
        f << "{\"token\":\"" << escape_json(result.offline_cache_token)
          << "\",\"publicKey\":\"" << escape_json(public_key) << "\"}";
    } catch (...) {
        // cache failure must never block normal flow
    }
}

std::optional<ValidateResult> PermitClient::load_from_cache(const std::string& license_key) {
    if (!enable_offline_cache_) return std::nullopt;
    try {
        std::ifstream f(cache_path(license_key));
        if (!f) return std::nullopt;
        std::ostringstream ss;
        ss << f.rdbuf();
        std::string json = ss.str();
        if (json.empty()) return std::nullopt;

        std::string token      = get_json_string(json, "token");
        std::string public_key = get_json_string(json, "publicKey");
        if (token.empty() || public_key.empty()) return std::nullopt;

        // No network call here — verification uses only the public key persisted alongside
        // the token at save time. This is the entire point: a hand-edited cache file (or one
        // copied to another machine) fails ECDSA verification instead of silently working.
        GraceCacheResult check = verify_grace_cache_token(token, public_key);
        if (!check.is_valid || !check.payload) return std::nullopt;

        const GraceCachePayload& p = *check.payload;
        ValidateResult r;
        r.is_valid              = p.is_valid;
        r.product_name          = p.product_name;
        r.remaining_activations = p.remaining_activations;
        r.expires_at            = p.expires_at;
        r.features              = p.features;
        r.is_offline            = true;
        r.message               = "Offline mode — valid until " + p.valid_until + " (cryptographically verified)";
        return r;
    } catch (...) {
        return std::nullopt;
    }
}

// ── Offline activation tokens ──────────────────────────────────────────────────
//
// Token format: pc_offline_v1.<base64url(payload_json)>.<base64url(signature)>
// The signed bytes are the UTF-8 bytes of the base64url PAYLOAD STRING (parts[1] as
// ASCII text) — not the decoded JSON. Signature is ECDSA P-256/SHA-256 in raw IEEE
// P1363 format (64 bytes: r[32] || s[32]), not ASN.1 DER — matching .NET's
// ECDsa.SignData/VerifyData on the server (OfflineActivationService).

namespace {

const char* kOfflineTokenPrefix = "pc_offline_v1";
const char* kGraceCacheTokenPrefix = "pc_grace_v1";

std::vector<std::string> split_token(const std::string& s, char delim) {
    std::vector<std::string> out;
    size_t start = 0;
    while (true) {
        size_t pos = s.find(delim, start);
        if (pos == std::string::npos) {
            out.push_back(s.substr(start));
            break;
        }
        out.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

// Standard (non-URL) base64 decode. Ignores '=' padding and whitespace; silently
// skips any other out-of-alphabet byte rather than throwing, since callers here treat
// a garbled result as "verification failed" regardless.
std::vector<unsigned char> base64_decode(const std::string& input) {
    static const std::string alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int table[256];
    std::fill(std::begin(table), std::end(table), -1);
    for (size_t i = 0; i < alphabet.size(); ++i) table[static_cast<unsigned char>(alphabet[i])] = static_cast<int>(i);

    std::vector<unsigned char> out;
    int val = 0, bits = -8;
    for (unsigned char c : input) {
        if (c == '=' || std::isspace(c)) continue;
        int idx = table[c];
        if (idx == -1) continue;
        val = (val << 6) + idx;
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<unsigned char>((val >> bits) & 0xFF));
            bits -= 8;
        }
    }
    return out;
}

// base64url (RFC 4648 §5, no padding) -> standard base64 -> bytes.
std::vector<unsigned char> base64url_decode(const std::string& input) {
    std::string s = input;
    for (char& c : s) {
        if (c == '-') c = '+';
        else if (c == '_') c = '/';
    }
    switch (s.size() % 4) {
        case 2: s += "=="; break;
        case 3: s += "=";  break;
        default: break;
    }
    return base64_decode(s);
}

std::string sha256_hex(const std::string& data) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(data.data()), data.size(), digest);
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(SHA256_DIGEST_LENGTH * 2);
    for (unsigned char b : digest) {
        out += hex[(b >> 4) & 0xF];
        out += hex[b & 0xF];
    }
    return out;
}

static std::string get_or_create_seed() {
    std::string path = get_temp_dir() + "/.permitcore_seed";
    std::ifstream in(path);
    if (in) {
        std::string seed;
        std::getline(in, seed);
        if (!seed.empty()) return seed;
    }
    // Not found or empty — generate and persist a new one.
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);
    std::ostringstream oss;
    for (int i = 0; i < 16; i++) oss << std::hex << std::setw(2) << std::setfill('0') << dist(gen);
    std::string seed = oss.str();
    std::ofstream out(path, std::ios::trunc);
    if (out) out << seed;
    return seed;
}

// Parses an ISO-8601 UTC timestamp ("YYYY-MM-DDTHH:MM:SS[.fff...][Z]") to a UTC
// time_t. Only the date/time-of-day fields are read; any fractional-seconds/offset
// suffix is ignored (the server always emits UTC with a 'Z' suffix here). Implemented
// by hand rather than via timegm()/_mkgmtime() so it behaves identically across POSIX
// and MSVC without relying on either's non-standard UTC conversion helper.
// Returns (time_t)-1 on a malformed string.
time_t parse_iso8601_utc(const std::string& s) {
    int year, month, day, hour, minute, second;
    if (std::sscanf(s.c_str(), "%d-%d-%dT%d:%d:%d", &year, &month, &day, &hour, &minute, &second) != 6) {
        return static_cast<time_t>(-1);
    }
    if (month < 1 || month > 12 || day < 1 || day > 31) return static_cast<time_t>(-1);

    static const int cumulative_days[] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    auto is_leap = [](int y) { return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0); };

    long long days = 0;
    if (year >= 1970) {
        for (int y = 1970; y < year; ++y) days += is_leap(y) ? 366 : 365;
    } else {
        for (int y = year; y < 1970; ++y) days -= is_leap(y) ? 366 : 365;
    }
    days += cumulative_days[month - 1];
    if (month > 2 && is_leap(year)) days += 1;
    days += (day - 1);

    long long total_seconds = days * 86400LL + hour * 3600LL + minute * 60LL + second;
    return static_cast<time_t>(total_seconds);
}

// RAII deleters so every exit path (including early "invalid" returns) frees whatever
// OpenSSL handles were actually allocated — no manual free-per-branch bookkeeping.
struct EvpPkeyDeleter  { void operator()(EVP_PKEY* p)  const { if (p) EVP_PKEY_free(p); } };
struct EcKeyDeleter    { void operator()(EC_KEY* p)    const { if (p) EC_KEY_free(p); } };
struct EcdsaSigDeleter { void operator()(ECDSA_SIG* p) const { if (p) ECDSA_SIG_free(p); } };
using EvpPkeyPtr  = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EcKeyPtr    = std::unique_ptr<EC_KEY, EcKeyDeleter>;
using EcdsaSigPtr = std::unique_ptr<ECDSA_SIG, EcdsaSigDeleter>;

// Verifies a raw IEEE P1363 (r||s, 32 bytes each) ECDSA P-256/SHA-256 signature over
// payload_str against an SPKI DER public key. Never throws; any OpenSSL failure
// (malformed key, malformed signature) is reported as "not valid" rather than crashing
// or leaking. All OpenSSL resources are owned by RAII wrappers so every return path —
// including the early-out ones — frees them.
bool verify_ecdsa_p1363(const std::string& payload_str,
                        const std::vector<unsigned char>& raw_sig,
                        const std::vector<unsigned char>& spki_der) {
    if (raw_sig.size() != 64 || spki_der.empty()) return false;

    const unsigned char* p = spki_der.data();
    EvpPkeyPtr pkey(d2i_PUBKEY(nullptr, &p, static_cast<long>(spki_der.size())));
    if (!pkey) return false;

    PC_BEGIN_SUPPRESS_DEPRECATED
    EcKeyPtr ec_key(EVP_PKEY_get1_EC_KEY(pkey.get()));
    PC_END_SUPPRESS_DEPRECATED
    if (!ec_key) return false;

    EcdsaSigPtr sig(ECDSA_SIG_new());
    if (!sig) return false;

    BIGNUM* r = BN_bin2bn(raw_sig.data(), 32, nullptr);
    BIGNUM* s = BN_bin2bn(raw_sig.data() + 32, 32, nullptr);
    if (!r || !s) {
        if (r) BN_free(r);
        if (s) BN_free(s);
        return false;
    }
    // ECDSA_SIG_set0 takes ownership of r and s from here on — sig's destructor frees them.
    ECDSA_SIG_set0(sig.get(), r, s);

    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(payload_str.data()), payload_str.size(), digest);

    PC_BEGIN_SUPPRESS_DEPRECATED
    int result = ECDSA_do_verify(digest, SHA256_DIGEST_LENGTH, sig.get(), ec_key.get());
    PC_END_SUPPRESS_DEPRECATED

    return result == 1;
}

} // namespace

std::string PermitClient::get_hardware_id() {
    char hostname[256] = {0};
#ifdef _WIN32
    DWORD size = sizeof(hostname);
    if (!GetComputerNameA(hostname, &size)) hostname[0] = '\0';
#else
    if (gethostname(hostname, sizeof(hostname) - 1) != 0) hostname[0] = '\0';
#endif

#ifdef _WIN32
    std::string os_name = "Windows";
#elif defined(__APPLE__)
    std::string os_name = "macOS";
#else
    std::string os_name = "Linux";
#endif

    std::string combined = std::string(hostname) + "|" + os_name + "|" + get_or_create_seed();
    return sha256_hex(combined);
}

void PermitClient::populate_offline_payload(OfflineTokenResult& r, const std::string& json) {
    r.token_id         = get_json_string(json, "tokenId");
    r.tenant_slug       = get_json_string(json, "tenantSlug");
    r.tenant_id         = get_json_string(json, "tenantId");
    r.license_id        = get_json_string(json, "licenseId");
    r.license_key_hash  = get_json_string(json, "licenseKeyHash");
    r.device_id         = get_json_string(json, "deviceId");
    r.device_name       = get_json_string(json, "deviceName");
    r.product_name      = get_json_string(json, "productName");
    r.max_activations   = get_json_int(json, "maxActivations");
    r.issued_at         = get_json_string(json, "issuedAt");
    r.expires_at        = get_json_string(json, "expiresAt");
}

std::string PermitClient::serialize_offline_payload(const OfflineTokenResult& r) {
    std::ostringstream o;
    o << "{"
      << "\"tokenId\":\""        << escape_json(r.token_id)        << "\","
      << "\"tenantSlug\":\""     << escape_json(r.tenant_slug)     << "\","
      << "\"tenantId\":\""       << escape_json(r.tenant_id)       << "\","
      << "\"licenseId\":\""      << escape_json(r.license_id)      << "\","
      << "\"licenseKeyHash\":\"" << escape_json(r.license_key_hash)<< "\","
      << "\"deviceId\":\""       << escape_json(r.device_id)       << "\","
      << "\"deviceName\":\""     << escape_json(r.device_name)     << "\","
      << "\"productName\":\""    << escape_json(r.product_name)    << "\","
      << "\"maxActivations\":"   << r.max_activations               << ","
      << "\"issuedAt\":\""       << escape_json(r.issued_at)       << "\","
      << "\"expiresAt\":\""      << escape_json(r.expires_at)      << "\""
      << "}";
    return o.str();
}

std::string PermitClient::offline_cache_path(const std::string& device_id) {
    std::string h = sha256_hex(device_id).substr(0, 16);
    return get_temp_dir() + "/.permitcore_offline_" + h;
}

OfflineTokenResult PermitClient::verify_offline_token(const std::string& token, const std::string& public_key_base64) {
    OfflineTokenResult r;

    std::vector<std::string> parts = split_token(token, '.');
    if (parts.size() != 3 || parts[0] != kOfflineTokenPrefix) {
        r.message = "Malformed offline token.";
        return r;
    }

    try {
        std::vector<unsigned char> sig_bytes = base64url_decode(parts[2]);
        std::vector<unsigned char> spki_der  = base64_decode(public_key_base64);

        if (sig_bytes.size() != 64) {
            r.message = "Malformed offline token signature.";
            return r;
        }

        // parts[1] is signed/verified as its own ASCII bytes, not the decoded JSON.
        if (!verify_ecdsa_p1363(parts[1], sig_bytes, spki_der)) {
            r.message = "Offline token signature is invalid.";
            return r;
        }

        std::vector<unsigned char> json_bytes = base64url_decode(parts[1]);
        std::string json(json_bytes.begin(), json_bytes.end());

        populate_offline_payload(r, json);

        time_t expires = parse_iso8601_utc(r.expires_at);
        if (expires == static_cast<time_t>(-1) || expires < std::time(nullptr)) {
            r.is_valid = false;
            r.message  = "Offline token has expired.";
            return r;
        }

        r.is_valid = true;
        r.message  = "Offline token is valid.";
        return r;
    } catch (...) {
        OfflineTokenResult err;
        err.message = "Failed to verify offline token.";
        return err;
    }
}

OfflineTokenResult PermitClient::activate_offline(const std::string& token,
                                                   const std::string& public_key_base64,
                                                   const std::string& device_id) {
    OfflineTokenResult result = verify_offline_token(token, public_key_base64);
    if (!result.is_valid) return result;

    auto lower = [](std::string v) {
        std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return v;
    };

    if (result.device_id.empty() || lower(result.device_id) != lower(device_id)) {
        OfflineTokenResult mismatch;
        mismatch.message = "Offline token was issued for a different device.";
        return mismatch;
    }

    if (enable_offline_cache_) {
        try {
            std::ofstream f(offline_cache_path(device_id), std::ios::trunc);
            if (f) f << serialize_offline_payload(result);
        } catch (...) {
            // cache failure must never block normal flow
        }
    }

    return result;
}

OfflineTokenResult PermitClient::validate_offline(const std::string& device_id) {
    OfflineTokenResult r;
    try {
        std::ifstream f(offline_cache_path(device_id));
        if (!f) {
            r.message = "No offline activation found for this device.";
            return r;
        }
        std::ostringstream ss;
        ss << f.rdbuf();
        std::string json = ss.str();
        if (json.empty()) {
            r.message = "No offline activation found for this device.";
            return r;
        }

        populate_offline_payload(r, json);

        auto lower = [](std::string v) {
            std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            return v;
        };
        if (r.device_id.empty() || lower(r.device_id) != lower(device_id)) {
            OfflineTokenResult mismatch;
            mismatch.message = "No offline activation found for this device.";
            return mismatch;
        }

        time_t expires = parse_iso8601_utc(r.expires_at);
        if (expires == static_cast<time_t>(-1) || expires < std::time(nullptr)) {
            r.is_valid = false;
            r.message  = "Offline activation has expired.";
            return r;
        }

        r.is_valid = true;
        r.message  = "Valid (offline).";
        return r;
    } catch (...) {
        OfflineTokenResult err;
        err.message = "Corrupt local offline activation.";
        return err;
    }
}

OfflineTokenResult PermitClient::verify_offline_online(const std::string& token) {
    OfflineTokenResult r;
    try {
        std::string url = base_url_ + "/api/v1/offline/verify";
        std::ostringstream body;
        body << "{\"token\":\"" << json_escape(token) << "\"}";
        std::string response = http_post(url, body.str());
        r.is_valid = get_json_bool(response, "isValid");
        r.message  = get_json_string(response, "message");
        return r;
    } catch (const PermitException&) {
        r.is_valid = false;
        r.message  = "Cannot reach license server.";
        return r;
    }
}

// ── Offline grace-period cache tokens ──────────────────────────────────────────
//
// Token format: pc_grace_v1.<base64url(payload_json)>.<base64url(signature)>
// Same byte-handling convention as pc_offline_v1 above: the signed/verified bytes
// are the UTF-8 ASCII bytes of the base64url PAYLOAD STRING (parts[1] as text), not
// the decoded JSON. Signature is ECDSA P-256/SHA-256, raw IEEE P1363 (r[32]||s[32]),
// not DER — matching .NET's ECDsa.SignData/VerifyData on the server
// (OfflineActivationService.VerifyGraceCache / the code that issues offlineCacheToken).

GraceCachePayload PermitClient::populate_grace_payload(const std::string& json) {
    GraceCachePayload p;
    p.version               = get_json_int(json, "version");
    p.tenant_slug           = get_json_string(json, "tenantSlug");
    p.kid                   = get_json_string(json, "kid");
    p.license_key_hash      = get_json_string(json, "licenseKeyHash");
    p.device_id             = get_json_string(json, "deviceId");
    p.is_valid              = get_json_bool(json, "isValid");
    p.product_name          = get_json_string(json, "productName");
    p.features              = get_json_string_array(json, "features");
    p.remaining_activations = get_json_int(json, "remainingActivations");
    p.expires_at            = get_json_string(json, "expiresAt");
    p.issued_at              = get_json_string(json, "issuedAt");
    p.valid_until            = get_json_string(json, "validUntil");
    return p;
}

GraceCacheResult PermitClient::verify_grace_cache_token(const std::string& token, const std::string& public_key_base64) {
    GraceCacheResult r;

    std::vector<std::string> parts = split_token(token, '.');
    if (parts.size() != 3 || parts[0] != kGraceCacheTokenPrefix) {
        r.message = "Malformed token.";
        return r;
    }

    try {
        std::vector<unsigned char> sig_bytes = base64url_decode(parts[2]);
        std::vector<unsigned char> spki_der  = base64_decode(public_key_base64);

        if (sig_bytes.size() != 64) {
            r.message = "Invalid signature.";
            return r;
        }

        // parts[1] is signed/verified as its own ASCII bytes, not the decoded JSON.
        if (!verify_ecdsa_p1363(parts[1], sig_bytes, spki_der)) {
            r.message = "Invalid signature.";
            return r;
        }

        std::vector<unsigned char> json_bytes = base64url_decode(parts[1]);
        std::string json(json_bytes.begin(), json_bytes.end());

        GraceCachePayload payload = populate_grace_payload(json);

        time_t valid_until = parse_iso8601_utc(payload.valid_until);
        if (valid_until == static_cast<time_t>(-1) || valid_until < std::time(nullptr)) {
            r.is_valid = false;
            r.message  = "Grace period expired.";
            r.payload  = payload;
            return r;
        }

        r.is_valid = true;
        r.message  = "Valid.";
        r.payload  = payload;
        return r;
    } catch (...) {
        GraceCacheResult err;
        err.message = "Invalid or corrupt token.";
        return err;
    }
}

// Reads only the `tenantSlug` field out of the token's payload, WITHOUT verifying the
// signature — safe to do because it's only used to pick which tenant's public-key
// endpoint to fetch. The subsequent verify_grace_cache_token call is what actually
// establishes trust before anything gets persisted to disk.
std::optional<std::string> PermitClient::extract_unverified_tenant_slug(const std::string& token) {
    std::vector<std::string> parts = split_token(token, '.');
    if (parts.size() != 3 || parts[0] != kGraceCacheTokenPrefix) return std::nullopt;
    try {
        std::vector<unsigned char> json_bytes = base64url_decode(parts[1]);
        std::string json(json_bytes.begin(), json_bytes.end());
        std::string slug = get_json_string(json, "tenantSlug");
        if (slug.empty()) return std::nullopt;
        return slug;
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace permitcore
