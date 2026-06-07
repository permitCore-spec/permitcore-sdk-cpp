#include "permitcore/permit_client.hpp"

#include <curl/curl.h>
#include <sstream>
#include <stdexcept>
#include <algorithm>
#include <cctype>

namespace permitcore {

// ── libcurl write callback ────────────────────────────────────────────────────

static size_t write_callback(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* buf = static_cast<std::string*>(userdata);
    buf->append(ptr, size * nmemb);
    return size * nmemb;
}

// ── Construction ──────────────────────────────────────────────────────────────

PermitClient::PermitClient(std::string base_url, long timeout_s)
    : base_url_(std::move(base_url)), timeout_s_(timeout_s)
{
    // Strip trailing slash
    while (!base_url_.empty() && base_url_.back() == '/') base_url_.pop_back();
    curl_global_init(CURL_GLOBAL_DEFAULT);
}

PermitClient::~PermitClient() {
    curl_global_cleanup();
}

// ── Public API ────────────────────────────────────────────────────────────────

ValidateResult PermitClient::validate(const std::string& license_key, const std::string& version) {
    std::string url = base_url_ + "/api/v1/validate/" + url_encode(license_key);
    if (!version.empty()) url += "?version=" + url_encode(version);
    std::string response = http_get(url);
    return parse_validate(response);
}

ValidateResult PermitClient::activate(const std::string& license_key, const ActivateOptions& opts) {
    std::string url = base_url_ + "/api/v1/activate";

    std::ostringstream body;
    body << "{\"licenseKey\":\"" << license_key << "\"";
    if (!opts.device_id.empty())   body << ",\"deviceId\":\""   << opts.device_id   << "\"";
    if (!opts.device_name.empty()) body << ",\"deviceName\":\"" << opts.device_name << "\"";
    if (!opts.version.empty())     body << ",\"version\":\""    << opts.version     << "\"";
    body << "}";

    std::string response = http_post(url, body.str());
    return parse_validate(response);
}

MeterResult PermitClient::meter(const std::string& license_key,
                                const std::string& event_name,
                                int quantity)
{
    std::string url = base_url_ + "/api/v1/meter";
    std::ostringstream body;
    body << "{\"licenseKey\":\"" << license_key << "\""
         << ",\"eventName\":\""  << event_name  << "\""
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

std::string PermitClient::get_json_string(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\":\"";
    auto pos = json.find(search);
    if (pos == std::string::npos) return {};
    pos += search.size();
    auto end = json.find('"', pos);
    if (end == std::string::npos) return {};
    return json.substr(pos, end - pos);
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

ValidateResult PermitClient::parse_validate(const std::string& json) {
    ValidateResult r;
    r.is_valid              = get_json_bool(json, "isValid");
    r.product_name          = get_json_string(json, "productName");
    r.remaining_activations = get_json_int(json, "remainingActivations");
    r.expires_at            = get_json_string(json, "expiresAt");
    r.message               = get_json_string(json, "message");
    r.vendor_warning        = get_json_string(json, "vendorWarning");
    r.is_trial              = get_json_bool(json, "isTrial");
    r.trial_days_remaining  = get_json_int(json, "trialDaysRemaining");
    r.node_locked           = get_json_bool(json, "nodeLocked");
    r.offline_grace_days    = get_json_int(json, "offlineGraceDays");
    r.min_version           = get_json_string(json, "minVersion");
    r.max_version           = get_json_string(json, "maxVersion");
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

} // namespace permitcore
