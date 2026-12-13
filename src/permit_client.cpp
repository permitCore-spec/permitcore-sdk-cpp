#include "permitcore/permit_client.hpp"

#include <curl/curl.h>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/bn.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <sstream>
#include <limits>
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
#include <filesystem>
#include <regex>
#include <thread>
#include <chrono>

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
static std::string get_temp_dir();

namespace {
class InvalidResponse : public PermitException { public: InvalidResponse() : PermitException("Invalid server response.") {} };
class CreditSchemaInvalid : public PermitException { public: CreditSchemaInvalid() : PermitException("Invalid credit response.") {} };
class HttpRejection : public PermitException {
public:
    long status;
    std::string body;
    HttpRejection(long code, std::string data)
        : PermitException("HTTP " + std::to_string(code) + "."), status(code), body(std::move(data)) {}
};

ValidateResult invalid_license() {
    ValidateResult result;
    result.error_code = "InvalidResponse";
    result.message = "Invalid server response.";
    return result;
}

ValidateResult license_response(const std::string& body) {
    try {
        const auto data = nlohmann::json::parse(body);
        if (!data.is_object() || !data.contains("isValid") || !data["isValid"].is_boolean() ||
            (data.contains("errorCode") && !data["errorCode"].is_null() && !data["errorCode"].is_string()))
            throw InvalidResponse();
        auto result = PermitClient::parse_validate(body);
        result.is_offline = false;
        if (!result.is_valid) result.offline_cache_token.clear();
        return result;
    } catch (const nlohmann::json::exception&) { throw InvalidResponse(); }
}

ValidateResult rejected_license(const HttpRejection& error) {
    ValidateResult result;
    try { result = PermitClient::parse_validate(error.body); }
    catch (const std::exception&) { /* A malformed rejection is still a rejection. */ }
    result.is_valid = false;
    result.is_offline = false;
    result.offline_cache_token.clear();
    if (result.error_code.empty()) result.error_code = "HttpError";
    if (result.message.empty()) result.message = error.what();
    return result;
}
}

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

static permitcore::FloatingSession floating_failure() {
    permitcore::FloatingSession result;
    result.error_code = "RequestFailed";
    result.message = "Cannot complete floating request.";
    return result;
}

static permitcore::FloatingSession parse_floating(const std::string& body) {
    const auto data = nlohmann::json::parse(body);
    if (!data.is_object() || !data.contains("success") || !data["success"].is_boolean())
        return floating_failure();
    auto optional_string = [&](const char* field) -> std::string {
        if (!data.contains(field) || data[field].is_null()) return "";
        return data[field].get<std::string>();
    };
    permitcore::FloatingSession result;
    result.success = data["success"].get<bool>();
    result.message = optional_string("message");
    result.error_code = optional_string("errorCode");
    if (!result.success) {
        if (result.error_code.empty()) result.error_code = "FloatingDenied";
        return result;
    }
    result.session_token = optional_string("sessionToken");
    result.expires_at = optional_string("expiresAt");
    if (result.session_token.find_first_not_of(" \t\r\n") == std::string::npos ||
        result.expires_at.find_first_not_of(" \t\r\n") == std::string::npos) return floating_failure();
    result.error_code.clear();
    return result;
}

bool PermitClient::try_meter(const std::string& license_key, const std::string& event_name,
                             int quantity, const std::string& meta_json) {
    try {
        nlohmann::json body{{"licenseKey",license_key},{"eventName",event_name},{"quantity",std::max(1,quantity)}};
        if (!meta_json.empty()) {
            auto meta = nlohmann::json::parse(meta_json);
            if (!meta.is_object()) return false;
            body["meta"] = std::move(meta);
        }
        long status = 0;
        auto response = http_post(base_url_ + "/api/v1/meter", body.dump(), &status);
        if (status < 200 || status >= 300) return false;
        auto data = nlohmann::json::parse(response);
        return data.is_object() && data.contains("recorded") && data["recorded"].is_boolean() && data["recorded"].get<bool>();
    } catch (const std::exception&) { return false; }
}

bool PermitClient::deactivate(const std::string& tenant_slug, const std::string& license_key,
                              const std::string& activation_id) {
    std::remove(cache_path(license_key).c_str());
    try {
        std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
        if (!handle) return false;
        std::unique_ptr<char, decltype(&curl_free)> escaped(
            curl_easy_escape(handle.get(), tenant_slug.c_str(), static_cast<int>(tenant_slug.size())), curl_free);
        if (!escaped) return false;
        long status = 0;
        http_post(base_url_ + "/api/v1/portal/" + escaped.get() + "/deactivate",
            nlohmann::json{{"licenseKey",license_key},{"activationId",activation_id}}.dump(), &status);
        return status == 204;
    } catch (const std::exception&) { return false; }
}

bool ValidateResult::has_feature(const std::string& feature) const {
    auto lower = [](unsigned char value) { return value >= 'A' && value <= 'Z' ? value + ('a' - 'A') : value; };
    for (const auto& candidate : features) {
        if (candidate.size() == feature.size() && std::equal(candidate.begin(), candidate.end(), feature.begin(),
            [&](unsigned char left, unsigned char right) { return lower(left) == lower(right); })) return true;
    }
    return false;
}

FloatingSession PermitClient::checkout(const std::string& license_key, const std::string& device_id,
                                             const std::string& device_name) {
    try {
        const auto hwid = device_id.empty() ? get_hardware_id() : device_id;
        std::string body = "{\"licenseKey\":\"" + json_escape(license_key) + "\",\"deviceId\":\"" + json_escape(hwid) + "\"";
        if (!device_name.empty()) body += ",\"deviceName\":\"" + json_escape(device_name) + "\"";
        body += "}";
        long status = 0;
        auto response = http_post(base_url_ + "/api/v1/float/checkout", body, &status);
        if (status < 200 || status >= 300) return floating_failure();
        return parse_floating(response);
    } catch (const std::exception&) { return floating_failure(); }
}

FloatingSession PermitClient::heartbeat(const std::string& session_token) {
    try {
        long status = 0;
        auto response = http_post(base_url_ + "/api/v1/float/heartbeat",
            "{\"sessionToken\":\"" + json_escape(session_token) + "\"}", &status);
        if (status < 200 || status >= 300) return floating_failure();
        return parse_floating(response);
    } catch (const std::exception&) { return floating_failure(); }
}

bool PermitClient::try_checkin(const std::string& session_token) {
    try {
        long status = 0;
        http_post(base_url_ + "/api/v1/float/checkin", "{\"sessionToken\":\"" + json_escape(session_token) + "\"}", &status);
        return status == 204;
    } catch (const std::exception&) { return false; }
}

void PermitClient::checkin(const std::string& session_token) { (void)try_checkin(session_token); }

// ── Construction ──────────────────────────────────────────────────────────────

PermitClient::PermitClient(std::string base_url, long timeout_s, bool enable_offline_cache,
    std::vector<std::string> trusted_public_keys, std::string cache_directory, std::string device_id, int max_retries)
    : base_url_(std::move(base_url)), timeout_s_(timeout_s), max_retries_(max_retries), enable_offline_cache_(enable_offline_cache),
      trusted_public_keys_(std::move(trusted_public_keys)), cache_directory_(cache_directory.empty() ? get_temp_dir() : std::move(cache_directory)), device_id_(std::move(device_id))
{
    if (timeout_s <= 0 || max_retries < 0 || max_retries > 5) throw std::invalid_argument("Timeout must be positive; max_retries must be between 0 and 5.");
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
        if (enable_offline_cache_ && !trusted_public_keys_.empty()) {
            auto data = nlohmann::json::parse(body); data["deviceId"] = effective_device_id(); body = data.dump();
        }

    try {
        ValidateResult r = license_response(http_post(url, body));
        if (r.is_valid) save_to_cache(license_key, r, effective_device_id(), expected_product_id, false);
        return r;
    } catch (const InvalidResponse&) {
        return invalid_license();
    } catch (const HttpRejection& error) {
        return rejected_license(error);
    } catch (const PermitException&) {
        // [S-Continuity] Server unreachable — fall back to the last cached successful
        // result, if still within its offline grace period.
        if (auto cached = load_from_cache(license_key, effective_device_id(), expected_product_id, false)) return *cached;
        ValidateResult r;
        r.is_valid   = false;
        r.error_code = "RequestFailed";
        r.message    = "Cannot reach license server.";
        r.is_offline = true;
        return r;
    }
}

ValidateResult PermitClient::activate(const std::string& license_key, const ActivateOptions& opts) {
    std::string url = base_url_ + "/api/v1/activate";
    auto effective_opts = opts; effective_opts.device_id = effective_device_id(opts.device_id);

    try {
        // [S-Nonce] Fetch a single-use nonce first (replay-attack protection) — required
        // by the server on every activate call.
        std::string nonce;
        try {
            auto data = nlohmann::json::parse(http_get(base_url_ + "/api/v1/nonce"));
            if (!data.is_object() || !data.contains("nonce") || !data["nonce"].is_string()) throw InvalidResponse();
            nonce = data["nonce"].get<std::string>();
            if (nonce.find_first_not_of(" \t\r\n") == std::string::npos) throw InvalidResponse();
        } catch (const nlohmann::json::exception&) { throw InvalidResponse(); }

        std::string body = build_activate_body(license_key, effective_opts, nonce);

        ValidateResult r = license_response(http_post(url, body));
        if (r.is_valid) save_to_cache(license_key, r, effective_opts.device_id, opts.expected_product_id, true);
        return r;
    } catch (const InvalidResponse&) {
        return invalid_license();
    } catch (const HttpRejection& error) {
        return rejected_license(error);
    } catch (const PermitException&) {
        // [S-Continuity] If this device already activated successfully before (e.g. an app
        // that re-runs activate() on every launch, or a reinstall that kept the cache file),
        // fall back to that cached result instead of failing outright.
        if (auto cached = load_from_cache(license_key, effective_opts.device_id, opts.expected_product_id, true)) return *cached;
        ValidateResult r;
        r.is_valid   = false;
        r.error_code = "RequestFailed";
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

CreditResult PermitClient::get_credit_balance(const std::string& license_key) {
    return credit_request("api/v1/credits/balance?licenseKey=" + url_encode(license_key), nullptr);
}
CreditResult PermitClient::consume_credits(const std::string& license_key, std::int64_t amount,
    const std::string& idempotency_key, const std::string& api_key, const std::string& reason) {
    if (api_key.empty() || api_key.find_first_of("\r\n") != std::string::npos) {
        CreditResult result; result.error_code="invalid_request"; return result;
    }
    auto payload=nlohmann::json{{"licenseKey",license_key},{"amount",amount},{"idempotencyKey",idempotency_key}};
    if (!reason.empty()) payload["reason"]=reason;
    auto body=payload.dump();return credit_request("api/v1/credits/consume", &body, api_key);
}
CreditResult PermitClient::grant_credits(const std::string& license_key, std::int64_t amount, const std::string& idempotency_key, const std::string& api_key, const std::string& reason) {
    if(api_key.empty()||api_key.find_first_of("\r\n")!=std::string::npos){CreditResult r;r.error_code="invalid_request";return r;}
    auto data=nlohmann::json{{"licenseKey",license_key},{"amount",amount},{"idempotencyKey",idempotency_key}};if(!reason.empty())data["reason"]=reason;
    auto body=data.dump();return credit_request("api/v1/credits/grant",&body,api_key);
}
CreditResult PermitClient::reverse_credit_grant(const std::string& license_key, const std::string& idempotency_key, const std::string& api_key) {
    if(api_key.empty()||api_key.find_first_of("\r\n")!=std::string::npos){CreditResult r;r.error_code="invalid_request";return r;}
    auto body=nlohmann::json{{"licenseKey",license_key},{"idempotencyKey",idempotency_key}}.dump();return credit_request("api/v1/credits/grant/reverse",&body,api_key);
}
TopUpReferenceResult PermitClient::create_top_up_reference(const std::string& license_key, const std::string& api_key) {
    TopUpReferenceResult result;
    if(api_key.empty()||api_key.find_first_of("\r\n")!=std::string::npos){result.error_code="invalid_request";return result;}
    try{
        auto body=nlohmann::json{{"licenseKey",license_key}}.dump();auto data=nlohmann::json::parse(http_request(base_url_+"/api/v1/credits/topup-reference",&body,nullptr,api_key));
        if(!data.is_object()||!data.contains("reference")||!data["reference"].is_string()||!data.contains("expiresAt")||!data["expiresAt"].is_string())throw CreditSchemaInvalid();
        result.reference=data["reference"].get<std::string>();result.expires_at=data["expiresAt"].get<std::string>();
        if(!std::regex_match(result.reference,std::regex("pctu_[a-f0-9]{64}"))||result.expires_at.empty())throw CreditSchemaInvalid();return result;
    }catch(const HttpRejection& e){try{result.error_code=nlohmann::json::parse(e.body).value("errorCode",std::string("http_error"));}catch(...){result.error_code="http_error";}}
    catch(const CreditSchemaInvalid&){result.error_code="invalid_response";}catch(...){result.error_code="request_failed";}
    result.reference.clear();result.expires_at.clear();return result;
}
CreditResult PermitClient::credit_request(const std::string& path, const std::string* body, const std::string& api_key) {
    CreditResult result;
    try {
        const auto data=nlohmann::json::parse(http_request(base_url_+"/"+path,body,nullptr,api_key));
        if (!data.is_object() || !data.contains("allowed") || !data["allowed"].is_boolean()) throw CreditSchemaInvalid();
        for (const auto* field : {"remaining","allowanceRemaining","topUpRemaining"})
            if (!data.contains(field) || !data[field].is_number_integer() ||
                (data[field].is_number_unsigned() && data[field].get<std::uint64_t>() > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))) throw CreditSchemaInvalid();
        result.allowed=data["allowed"].get<bool>();result.remaining=data["remaining"].get<std::int64_t>();
        result.allowance_remaining=data["allowanceRemaining"].get<std::int64_t>();result.top_up_remaining=data["topUpRemaining"].get<std::int64_t>();
        if(data.contains("periodEndsAt") && !data["periodEndsAt"].is_null()) result.period_ends_at=data["periodEndsAt"].get<std::string>();
        result.replayed=data.value("replayed",false);
        if(data.contains("errorCode") && !data["errorCode"].is_null()) result.error_code=data["errorCode"].get<std::string>();
        return result;
    } catch (const HttpRejection& error) {
        try { auto data=nlohmann::json::parse(error.body); result.error_code=data.value("errorCode",std::string("http_error")); }
        catch (...) {result.error_code="http_error";}
    } catch (const CreditSchemaInvalid&) { result=CreditResult{};result.error_code="invalid_response"; }
    catch (...) { result=CreditResult{};result.error_code="request_failed"; }
    result.allowed=false;return result;
}

std::string PermitClient::http_get(const std::string& url) {
    return http_request(url, nullptr, nullptr);
}

std::string PermitClient::http_post(const std::string& url, const std::string& body, long* status_code) {
    return http_request(url, &body, status_code);
}

std::string PermitClient::http_request(const std::string& url, const std::string* body, long* status_code, const std::string& api_key) {
    const auto path = url.substr(base_url_.size());
    const bool safe = body ? (path == "/api/v1/validate" || path == "/api/v1/float/heartbeat") :
        (path == "/api/v1/nonce" || std::regex_match(path, std::regex("/api/v1/[^/]+/public-key")));
    for (int attempt = 0; ; ++attempt) {
        std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
        if (!curl) throw PermitException("Failed to initialise libcurl handle");
        std::string response;
        std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(
            curl_slist_append(nullptr, "Content-Type: application/json"), curl_slist_free_all);
        if (!api_key.empty()) headers.reset(curl_slist_append(headers.release(), ("X-Api-Key: " + api_key).c_str()));
        curl_easy_setopt(curl.get(), CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, write_callback);
        curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
        curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT, timeout_s_);
        curl_easy_setopt(curl.get(), CURLOPT_CONNECTTIMEOUT, timeout_s_);
        curl_easy_setopt(curl.get(), CURLOPT_FOLLOWLOCATION, 0L);
        if (body) {
            curl_easy_setopt(curl.get(), CURLOPT_HTTPHEADER, headers.get());
            curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, body->c_str());
        }
        const auto result = curl_easy_perform(curl.get());
        long status = 0;
        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
        if (status_code) *status_code = status;
        if (status >= 300 && status < 500) throw HttpRejection(status, std::move(response));
        if (result != CURLE_OK && status >= 200 && status < 300) throw InvalidResponse();
        if (status >= 500 || result != CURLE_OK) {
            if (safe && attempt < max_retries_) {
                curl.reset();
                headers.reset();
                std::this_thread::sleep_for(std::chrono::milliseconds(std::min(2000, 250 * (1 << attempt))));
                continue;
            }
            throw PermitException("Request failed.");
        }
        return response;
    }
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

std::string PermitClient::effective_device_id(const std::string& requested) {
    auto canonical = [](std::string value) {
        auto begin = value.find_first_not_of(" \t\r\n");
        if (begin == std::string::npos) return std::string();
        value = value.substr(begin, value.find_last_not_of(" \t\r\n") - begin + 1);
        std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return value;
    };
    auto id = canonical(requested);
    if (id.empty()) id = canonical(device_id_);
    return id.empty() ? canonical(get_hardware_id()) : id;
}

std::string PermitClient::proof_hash(const std::string& value) {
    unsigned char bytes[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(value.data()), value.size(), bytes);
    std::ostringstream out;
    for (auto byte : bytes) out << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte);
    return out.str();
}
std::string PermitClient::cache_path(const std::string& key) {
    return (std::filesystem::path(cache_directory_) / (".permitcore_cache_v2_"+proof_hash(key))).string();
}
std::optional<GraceCachePayload> PermitClient::trusted_grace_token(const std::string& token, const std::string& key,
    const std::string& device_id, const std::string& product_id, bool activation) {
    auto equal = [](std::string a, std::string b) {
        std::transform(a.begin(), a.end(), a.begin(), [](unsigned char c) { return std::tolower(c); });
        std::transform(b.begin(), b.end(), b.begin(), [](unsigned char c) { return std::tolower(c); }); return a == b;
    };
    for (const auto& pin : trusted_public_keys_) {
        auto result = verify_grace_cache_token(token, pin);
        if (!result.is_valid || !result.payload) continue;
        const auto& p = *result.payload;
        if (!p.is_valid || p.license_key_sha256 != proof_hash(key) || p.product_id.empty() ||
            (!product_id.empty() && !equal(p.product_id, product_id)) ||
            (!p.device_id.empty() && (p.device_id.find_first_not_of(" \t\r\n") == std::string::npos || effective_device_id(p.device_id) != device_id)) ||
            ((activation || p.node_locked != false) && (p.device_activated != true || p.device_id.empty()))) continue;
        return p;
    }
    return std::nullopt;
}
void PermitClient::save_to_cache(const std::string& key, const ValidateResult& result, const std::string& device_id,
    const std::string& product_id, bool activation) {
    if (!enable_offline_cache_ || result.offline_cache_token.empty()) return;
    try {
        if (!trusted_grace_token(result.offline_cache_token, key, device_id, product_id, activation)) return;
        std::filesystem::create_directories(cache_directory_);
        std::ofstream file(cache_path(key), std::ios::trunc);
        if (file) file << nlohmann::json{{"token", result.offline_cache_token}}.dump();
    } catch (...) { /* Cache failure never blocks the online response. */ }
}
std::optional<ValidateResult> PermitClient::load_from_cache(const std::string& key, const std::string& device_id,
    const std::string& product_id, bool activation) {
    if (!enable_offline_cache_) return std::nullopt;
    try {
        std::ifstream file(cache_path(key)); if (!file) return std::nullopt;
        nlohmann::json entry; file >> entry;
        auto proof = trusted_grace_token(entry.at("token").get<std::string>(), key, device_id, product_id, activation);
        if (!proof) return std::nullopt;
        const auto& p = *proof;
        ValidateResult r; r.is_valid = true; r.product_id = p.product_id; r.node_locked = p.node_locked == true;
        r.product_name = p.product_name; r.remaining_activations = p.remaining_activations;
        r.expires_at = p.expires_at; r.features = p.features; r.is_offline = true;
        r.message = "Offline mode — valid until "+p.valid_until+" (cryptographically verified)";
        return r;
    } catch (...) { return std::nullopt; }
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

// Strict ISO-8601 deadline parsing, including explicit offsets and calendar validity.
time_t parse_iso8601_utc(const std::string& value) {
    static const std::regex format(R"(^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$)");
    std::smatch match;
    if (!std::regex_match(value, match, format)) return static_cast<time_t>(-1);
    int year = std::stoi(match[1]), month = std::stoi(match[2]), day = std::stoi(match[3]);
    int hour = std::stoi(match[4]), minute = std::stoi(match[5]), second = std::stoi(match[6]);
    auto leap = [](int y) { return y % 4 == 0 && (y % 100 != 0 || y % 400 == 0); };
    static const int lengths[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (year < 1 || month < 1 || month > 12 || day < 1 || day > lengths[month-1] + (month == 2 && leap(year)) ||
        hour > 23 || minute > 59 || second > 59) return static_cast<time_t>(-1);
    long long days = 0;
    if (year >= 1970) for (int y = 1970; y < year; ++y) days += leap(y) ? 366 : 365;
    else for (int y = year; y < 1970; ++y) days -= leap(y) ? 366 : 365;
    for (int m = 1; m < month; ++m) days += lengths[m-1] + (m == 2 && leap(year));
    days += day-1;
    int offset = 0;
    std::string zone = match[7];
    if (zone != "Z") {
        int h = std::stoi(zone.substr(1,2)), m = std::stoi(zone.substr(4,2));
        if (h > 23 || m > 59) return static_cast<time_t>(-1);
        offset = (h*60+m)*60*(zone[0] == '+' ? 1 : -1);
    }
    return static_cast<time_t>(days*86400LL+hour*3600LL+minute*60LL+second-offset);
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
    r.product_id = nlohmann::json::parse(json).value("productId", std::string());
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

std::string PermitClient::offline_cache_path(const std::string& device_id) {
    return (std::filesystem::path(cache_directory_) / (".permitcore_offline_v2_"+proof_hash(device_id))).string();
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

        if (nlohmann::json::parse(json).at("version").get<int>() != 1) return r;
        populate_offline_payload(r, json);

        time_t expires = parse_iso8601_utc(r.expires_at);
        if (expires == static_cast<time_t>(-1) || expires <= std::time(nullptr)) {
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

OfflineTokenResult PermitClient::trusted_offline_token(const std::string& token, const std::string& id, const std::string& product) {
    for (const auto& pin : trusted_public_keys_) {
        auto r = verify_offline_token(token, pin);
        auto actual_product = r.product_id; auto expected = product;
        std::transform(actual_product.begin(), actual_product.end(), actual_product.begin(), [](unsigned char c) { return std::tolower(c); });
        std::transform(expected.begin(), expected.end(), expected.begin(), [](unsigned char c) { return std::tolower(c); });
        if (r.is_valid && r.device_id.find_first_not_of(" \t\r\n") != std::string::npos && effective_device_id(r.device_id) == id &&
            (expected.empty() || actual_product == expected)) return r;
    }
    OfflineTokenResult failed; failed.message = "Offline token trust or context check failed."; return failed;
}
OfflineTokenResult PermitClient::activate_offline(const std::string& token, const std::string& device_id, const std::string& product_id) {
    auto id = effective_device_id(device_id);
    auto result = trusted_offline_token(token, id, product_id);
    if (result.is_valid && enable_offline_cache_) {
        try {
            std::filesystem::create_directories(cache_directory_);
            std::ofstream file(offline_cache_path(id), std::ios::trunc);
            if (file) file << nlohmann::json{{"token", token}}.dump();
        } catch (...) { /* Disk failure does not invalidate the verified token. */ }
    }
    return result;
}
OfflineTokenResult PermitClient::validate_offline(const std::string& device_id, const std::string& product_id) {
    if (enable_offline_cache_) try {
        auto id = effective_device_id(device_id);
        std::ifstream file(offline_cache_path(id)); nlohmann::json entry; file >> entry;
        return trusted_offline_token(entry.at("token").get<std::string>(), id, product_id);
    } catch (...) { }
    OfflineTokenResult failed; failed.message = "No trusted offline activation found."; return failed;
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
    const auto data = nlohmann::json::parse(json);
    if (!data.is_object()) throw PermitException("Malformed grace payload.");
    p.product_id = data.value("productId", std::string());
    p.license_key_sha256 = data.value("licenseKeySha256", std::string());
    if (data.contains("deviceActivated") && !data["deviceActivated"].is_null()) p.device_activated = data["deviceActivated"].get<bool>();
    if (data.contains("nodeLocked") && !data["nodeLocked"].is_null()) p.node_locked = data["nodeLocked"].get<bool>();
    p.version               = get_json_int(json, "version");
    p.tenant_slug           = get_json_string(json, "tenantSlug");
    p.kid                   = get_json_string(json, "kid");
    p.license_key_hash      = get_json_string(json, "licenseKeyHash");
    p.device_id             = get_json_string(json, "deviceId");
    p.is_valid              = data.at("isValid").get<bool>();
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
        if (payload.version != 1 || valid_until == static_cast<time_t>(-1) || valid_until <= std::time(nullptr)) {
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

} // namespace permitcore
