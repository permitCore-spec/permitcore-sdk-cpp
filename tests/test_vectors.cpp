// Cross-SDK protocol test-vector runner (CTO review F-27).
//
// Loads SDKs/test-vectors/vectors.json (generated + self-verified by
// SDKs/test-vectors/generator — never modified here) and drives this SDK's own
// PermitClient::verify_offline_token / PermitClient::verify_grace_cache_token against
// every vector, asserting both the accept/reject outcome (expectValid) and, for the
// vectors that are expected to verify, the individual payload fields the SDK exposes.
//
// No JSON library is vendored in this SDK (see permit_client.cpp's own hand-rolled
// key/value scanner), and vectors.json has real nested structure (objects inside
// arrays, string arrays, null) that the production scanner isn't built for — so this
// file has its own small recursive-descent JSON parser, scoped to this test only. It
// is deliberately NOT a dependency of the shipped library; pulling in a full JSON
// library for one test file would be a heavier and less SDK-appropriate dependency
// than a ~100-line parser used nowhere else.
//
// Hand-rolled, assert-and-continue style (no GoogleTest/Catch2 vendored in this SDK) —
// every failure is recorded and printed, and main() exits non-zero if any check failed,
// so `ctest` reports it as a failed test rather than silently passing.

#include "permitcore/permit_client.hpp"

#include <cctype>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#ifndef PERMITCORE_TEST_VECTORS_JSON
#error "PERMITCORE_TEST_VECTORS_JSON must be defined by CMake to the absolute path of vectors.json"
#endif

using namespace permitcore;

// ── Minimal JSON value + recursive-descent parser (test-only) ─────────────────────

namespace {

enum class JType { Null, Bool, Number, String, Array, Object };

struct JValue {
    JType type = JType::Null;
    bool b = false;
    double num = 0.0;
    std::string str;
    std::vector<JValue> arr;
    std::map<std::string, JValue> obj;

    bool is_null() const { return type == JType::Null; }

    // Object field access. Missing key -> null JValue (never throws) so callers can
    // use has()/is_null() to decide what's optional in this fixed schema.
    const JValue& operator[](const std::string& key) const {
        static const JValue kNull{};
        auto it = obj.find(key);
        return it == obj.end() ? kNull : it->second;
    }

    bool has(const std::string& key) const { return obj.find(key) != obj.end(); }

    std::string as_string() const { return type == JType::String ? str : std::string(); }
    int as_int() const { return type == JType::Number ? static_cast<int>(num + (num >= 0 ? 0.5 : -0.5)) : 0; }
    bool as_bool() const { return type == JType::Bool && b; }

    std::vector<std::string> as_string_array() const {
        std::vector<std::string> out;
        if (type != JType::Array) return out;
        for (const auto& v : arr) out.push_back(v.as_string());
        return out;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& s) : s_(s) {}

    JValue parse() {
        skip_ws();
        JValue v = parse_value();
        skip_ws();
        return v;
    }

private:
    const std::string& s_;
    size_t pos_ = 0;

    char peek() const { return pos_ < s_.size() ? s_[pos_] : '\0'; }
    char advance() { return s_[pos_++]; }
    void skip_ws() { while (pos_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[pos_]))) ++pos_; }

    [[noreturn]] void fail(const std::string& msg) const {
        throw std::runtime_error("vectors.json parse error at offset " + std::to_string(pos_) + ": " + msg);
    }

    void expect(char c) {
        if (peek() != c) fail(std::string("expected '") + c + "'");
        ++pos_;
    }

    JValue parse_value() {
        skip_ws();
        switch (peek()) {
            case '{': return parse_object();
            case '[': return parse_array();
            case '"': return parse_string_value();
            case 't': case 'f': return parse_bool();
            case 'n': return parse_null();
            default:  return parse_number();
        }
    }

    JValue parse_object() {
        JValue v; v.type = JType::Object;
        expect('{');
        skip_ws();
        if (peek() == '}') { ++pos_; return v; }
        while (true) {
            skip_ws();
            JValue key = parse_string_value();
            skip_ws();
            expect(':');
            JValue val = parse_value();
            v.obj[key.str] = std::move(val);
            skip_ws();
            if (peek() == ',') { ++pos_; continue; }
            expect('}');
            break;
        }
        return v;
    }

    JValue parse_array() {
        JValue v; v.type = JType::Array;
        expect('[');
        skip_ws();
        if (peek() == ']') { ++pos_; return v; }
        while (true) {
            v.arr.push_back(parse_value());
            skip_ws();
            if (peek() == ',') { ++pos_; continue; }
            expect(']');
            break;
        }
        return v;
    }

    static void append_utf8(std::string& out, unsigned int cp) {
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

    unsigned int parse_hex4() {
        if (pos_ + 4 > s_.size()) fail("truncated \\u escape");
        unsigned int v = static_cast<unsigned int>(std::stoul(s_.substr(pos_, 4), nullptr, 16));
        pos_ += 4;
        return v;
    }

    JValue parse_string_value() {
        JValue v; v.type = JType::String;
        expect('"');
        std::string out;
        while (true) {
            if (pos_ >= s_.size()) fail("unterminated string");
            char c = advance();
            if (c == '"') break;
            if (c != '\\') { out += c; continue; }
            if (pos_ >= s_.size()) fail("unterminated escape");
            char esc = advance();
            switch (esc) {
                case '"':  out += '"';  break;
                case '\\': out += '\\'; break;
                case '/':  out += '/';  break;
                case 'b':  out += '\b'; break;
                case 'f':  out += '\f'; break;
                case 'n':  out += '\n'; break;
                case 'r':  out += '\r'; break;
                case 't':  out += '\t'; break;
                case 'u': {
                    unsigned int cp = parse_hex4();
                    if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 1 < s_.size() && s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                        pos_ += 2;
                        unsigned int low = parse_hex4();
                        if (low >= 0xDC00 && low <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                        }
                    }
                    append_utf8(out, cp);
                    break;
                }
                default: fail("bad escape");
            }
        }
        v.str = std::move(out);
        return v;
    }

    JValue parse_bool() {
        JValue v; v.type = JType::Bool;
        if (s_.compare(pos_, 4, "true") == 0) { v.b = true; pos_ += 4; return v; }
        if (s_.compare(pos_, 5, "false") == 0) { v.b = false; pos_ += 5; return v; }
        fail("bad literal");
    }

    JValue parse_null() {
        if (s_.compare(pos_, 4, "null") != 0) fail("bad literal");
        pos_ += 4;
        return JValue{}; // type == Null
    }

    JValue parse_number() {
        size_t start = pos_;
        if (peek() == '-') ++pos_;
        while (pos_ < s_.size() && (std::isdigit(static_cast<unsigned char>(s_[pos_])) || s_[pos_] == '.' ||
                                     s_[pos_] == 'e' || s_[pos_] == 'E' || s_[pos_] == '+' || s_[pos_] == '-')) {
            ++pos_;
        }
        if (pos_ == start) fail("bad number");
        JValue v; v.type = JType::Number;
        v.num = std::stod(s_.substr(start, pos_ - start));
        return v;
    }
};

std::string read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + path);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// ── Check bookkeeping ───────────────────────────────────────────────────────────

int g_total = 0;
int g_failed = 0;

void check(bool cond, const std::string& context, const std::string& what) {
    ++g_total;
    if (!cond) {
        ++g_failed;
        std::cerr << "FAIL [" << context << "] " << what << "\n";
    }
}

void check_eq(const std::string& actual, const std::string& expected, const std::string& context, const std::string& field) {
    check(actual == expected, context, field + ": expected \"" + expected + "\" got \"" + actual + "\"");
}

void check_eq(int actual, int expected, const std::string& context, const std::string& field) {
    check(actual == expected, context,
          field + ": expected " + std::to_string(expected) + " got " + std::to_string(actual));
}

void check_eq(bool actual, bool expected, const std::string& context, const std::string& field) {
    check(actual == expected, context,
          field + ": expected " + std::string(expected ? "true" : "false") + " got " + (actual ? "true" : "false"));
}

void check_eq_strvec(const std::vector<std::string>& actual, const std::vector<std::string>& expected,
                      const std::string& context, const std::string& field) {
    check(actual == expected, context, field + ": string array mismatch (sizes " + std::to_string(actual.size()) +
                                        " vs " + std::to_string(expected.size()) + ")");
}

} // namespace

// ── Vector runners ────────────────────────────────────────────────────────────────

static void run_offline_vectors(const JValue& vectors, const std::string& public_key_b64) {
    for (const auto& v : vectors.arr) {
        std::string name = v["name"].as_string();
        std::string ctx = "offline/" + name;
        bool expect_valid = v["expectValid"].as_bool();

        OfflineTokenResult r = PermitClient::verify_offline_token(v["token"].as_string(), public_key_b64);
        check_eq(r.is_valid, expect_valid, ctx, "is_valid");

        if (expect_valid && !v["expectedPayload"].is_null()) {
            const JValue& p = v["expectedPayload"];
            check_eq(r.token_id,        p["tokenId"].as_string(),        ctx, "token_id");
            check_eq(r.tenant_slug,     p["tenantSlug"].as_string(),     ctx, "tenant_slug");
            check_eq(r.tenant_id,       p["tenantId"].as_string(),       ctx, "tenant_id");
            check_eq(r.license_id,      p["licenseId"].as_string(),      ctx, "license_id");
            check_eq(r.license_key_hash,p["licenseKeyHash"].as_string(), ctx, "license_key_hash");
            check_eq(r.device_id,       p["deviceId"].as_string(),       ctx, "device_id");
            check_eq(r.device_name,     p["deviceName"].as_string(),     ctx, "device_name");
            check_eq(r.product_name,    p["productName"].as_string(),    ctx, "product_name");
            check_eq(r.max_activations, p["maxActivations"].as_int(),    ctx, "max_activations");
            check_eq(r.issued_at,       p["issuedAt"].as_string(),       ctx, "issued_at");
            check_eq(r.expires_at,      p["expiresAt"].as_string(),      ctx, "expires_at");
            // Note: `kid` is present in the wire payload/vectors.json but is not a field
            // on permitcore::OfflineTokenResult (the SDK doesn't expose it) — nothing to
            // compare here, deliberately.
        }
    }
}

static void run_grace_vectors(const JValue& vectors, const std::string& public_key_b64) {
    for (const auto& v : vectors.arr) {
        std::string name = v["name"].as_string();
        std::string ctx = "grace/" + name;
        bool expect_valid = v["expectValid"].as_bool();

        GraceCacheResult r = PermitClient::verify_grace_cache_token(v["token"].as_string(), public_key_b64);
        check_eq(r.is_valid, expect_valid, ctx, "is_valid");

        if (expect_valid && !v["expectedPayload"].is_null()) {
            check(r.payload.has_value(), ctx, "payload: expected a value on a valid token");
            if (r.payload) {
                const GraceCachePayload& p = *r.payload;
                const JValue& e = v["expectedPayload"];
                check_eq(p.version,               e["version"].as_int(),               ctx, "version");
                check_eq(p.tenant_slug,           e["tenantSlug"].as_string(),          ctx, "tenant_slug");
                check_eq(p.kid,                   e["kid"].as_string(),                 ctx, "kid");
                check_eq(p.license_key_hash,      e["licenseKeyHash"].as_string(),      ctx, "license_key_hash");
                check_eq(p.device_id,             e["deviceId"].as_string(),            ctx, "device_id");
                check_eq(p.is_valid,              e["isValid"].as_bool(),               ctx, "is_valid(payload)");
                check_eq(p.product_name,          e["productName"].as_string(),         ctx, "product_name");
                check_eq_strvec(p.features,        e["features"].as_string_array(),      ctx, "features");
                check_eq(p.remaining_activations, e["remainingActivations"].as_int(),   ctx, "remaining_activations");
                check_eq(p.expires_at,            e["expiresAt"].as_string(),           ctx, "expires_at");
                check_eq(p.issued_at,             e["issuedAt"].as_string(),            ctx, "issued_at");
                check_eq(p.valid_until,           e["validUntil"].as_string(),          ctx, "valid_until");
            }
        }
    }
}

// ── Product-scoping checks (added 2026-09-17) ──────────────────────────────────────
//
// The request-body-building logic used to be inlined directly inside validate()/activate(),
// which make real libcurl HTTP calls with no injectable mock seam in this SDK. Rather than
// stand up a local HTTP listener (a heavier, more platform-sensitive addition for a
// dependency-free SDK than this fix warrants), it was refactored into
// PermitClient::build_validate_body / build_activate_body — small, pure, side-effect-free
// functions that validate()/activate() now just call — and PermitClient::parse_validate was
// widened from private to public (backward compatible: strictly more access, no existing
// caller can break). Both are exercised directly here with zero network I/O, proving the exact
// same thing an HTTP-body-capturing test would, without the added complexity/fragility of a
// real socket server in this test binary.

static void run_product_scoping_checks() {
    // build_validate_body: expectedProductId omitted when not set.
    {
        std::string body = PermitClient::build_validate_body("PERMIT-TEST", "", "");
        check(body.find("expectedProductId") == std::string::npos,
              "product_scoping/validate_body_omits", "body must not contain expectedProductId: " + body);
    }
    {
        std::string body = PermitClient::build_validate_body("PERMIT-TEST", "1.0", "");
        check(body.find("expectedProductId") == std::string::npos,
              "product_scoping/validate_body_omits_with_version", "body must not contain expectedProductId: " + body);
    }

    // build_validate_body: expectedProductId included, correctly escaped/shaped, when set.
    {
        std::string body = PermitClient::build_validate_body(
            "PERMIT-TEST", "", "11111111-1111-1111-1111-111111111111");
        check(body.find("\"expectedProductId\":\"11111111-1111-1111-1111-111111111111\"") != std::string::npos,
              "product_scoping/validate_body_includes", "body missing expectedProductId field: " + body);
    }

    // build_activate_body: expectedProductId omitted when not set.
    {
        ActivateOptions opts;
        opts.device_id = "dev-1";
        std::string body = PermitClient::build_activate_body("PERMIT-TEST", opts, "nonce-abc");
        check(body.find("expectedProductId") == std::string::npos,
              "product_scoping/activate_body_omits", "body must not contain expectedProductId: " + body);
    }

    // build_activate_body: expectedProductId included when set via ActivateOptions.
    {
        ActivateOptions opts;
        opts.device_id           = "dev-1";
        opts.expected_product_id = "22222222-2222-2222-2222-222222222222";
        std::string body = PermitClient::build_activate_body("PERMIT-TEST", opts, "nonce-abc");
        check(body.find("\"expectedProductId\":\"22222222-2222-2222-2222-222222222222\"") != std::string::npos,
              "product_scoping/activate_body_includes", "body missing expectedProductId field: " + body);
    }

    // parse_validate: productId is parsed into ValidateResult::product_id.
    {
        std::string json = "{\"isValid\":true,\"productId\":\"11111111-1111-1111-1111-111111111111\"}";
        ValidateResult r = PermitClient::parse_validate(json);
        check_eq(r.product_id, std::string("11111111-1111-1111-1111-111111111111"),
                 "product_scoping/parse_product_id", "product_id");
    }

    // parse_validate: errorCode "WrongProduct" is a plain string field — no special enum
    // handling needed on this SDK's side, same as any other error_code value.
    {
        std::string json =
            "{\"isValid\":false,\"errorCode\":\"WrongProduct\","
            "\"productId\":\"33333333-3333-3333-3333-333333333333\","
            "\"message\":\"This license does not cover the requested product.\"}";
        ValidateResult r = PermitClient::parse_validate(json);
        check_eq(r.is_valid, false, "product_scoping/wrong_product_response", "is_valid");
        check_eq(r.error_code, std::string("WrongProduct"), "product_scoping/wrong_product_response", "error_code");
        check_eq(r.product_id, std::string("33333333-3333-3333-3333-333333333333"),
                 "product_scoping/wrong_product_response", "product_id");
    }
}

int main() {
    {
        auto result = permitcore::PermitClient::parse_validate("{\"isValid\":true,\"paymentStatus\":\"past_due\",\"isInGracePeriod\":true}");
        check_eq(result.payment_status, std::string("past_due"), "payment_state", "payment_status");
        check_eq(result.is_in_grace_period, true, "payment_state", "is_in_grace_period");
    }
    std::string path = PERMITCORE_TEST_VECTORS_JSON;
    std::cout << "Loading test vectors from " << path << "\n";

    JValue root;
    try {
        std::string raw = read_file(path);
        root = JsonParser(raw).parse();
    } catch (const std::exception& ex) {
        std::cerr << "Failed to load/parse vectors.json: " << ex.what() << "\n";
        return 1;
    }

    std::string public_key_b64 = root["signingKeyPair"]["publicKeyBase64Spki"].as_string();
    if (public_key_b64.empty()) {
        std::cerr << "signingKeyPair.publicKeyBase64Spki missing/empty in vectors.json\n";
        return 1;
    }

    run_offline_vectors(root["offlineTokenVectors"], public_key_b64);
    run_grace_vectors(root["graceTokenVectors"], public_key_b64);
    run_product_scoping_checks();

    std::cout << (g_total - g_failed) << "/" << g_total << " checks passed"
               << (g_failed ? "" : " (all green)") << "\n";

    return g_failed == 0 ? 0 : 1;
}
