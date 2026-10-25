#include "permitcore/permit_client.hpp"
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <random>
#include <sstream>
#include <stdexcept>

using Json = nlohmann::json;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
static void check(bool value, const std::string& message) { if (!value) throw std::runtime_error(message); }
static Key pair() {
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), EVP_PKEY_CTX_free);
    check(context && EVP_PKEY_keygen_init(context.get()) > 0, "keygen initialization");
    check(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(context.get(), NID_X9_62_prime256v1) > 0, "keygen curve");
    EVP_PKEY* raw = nullptr; check(EVP_PKEY_keygen(context.get(), &raw) > 0, "keygen");
    return Key(raw, EVP_PKEY_free);
}
static std::string b64(const std::vector<unsigned char>& bytes, bool url = false) {
    std::string value(4*((bytes.size()+2)/3), '\0');
    EVP_EncodeBlock(reinterpret_cast<unsigned char*>(value.data()), bytes.data(), static_cast<int>(bytes.size()));
    if (url) { for (auto& c : value) { if (c == '+') c = '-'; if (c == '/') c = '_'; } while (!value.empty() && value.back() == '=') value.pop_back(); }
    return value;
}
static std::string pin(EVP_PKEY* key) {
    std::vector<unsigned char> bytes(i2d_PUBKEY(key, nullptr)); auto* output = bytes.data(); i2d_PUBKEY(key, &output);
    return b64(bytes);
}
static std::string hash(const std::string& value) {
    unsigned char bytes[32]; SHA256(reinterpret_cast<const unsigned char*>(value.data()), value.size(), bytes);
    std::ostringstream out; for (auto byte : bytes) out << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte);
    return out.str();
}
static std::string sign(const std::string& prefix, const Json& payload, EVP_PKEY* key) {
    auto text = payload.dump(); auto body = b64(std::vector<unsigned char>(text.begin(), text.end()), true);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    check(EVP_DigestSignInit(context.get(), nullptr, EVP_sha256(), nullptr, key) > 0, "sign initialization");
    check(EVP_DigestSignUpdate(context.get(), body.data(), body.size()) > 0, "sign body");
    size_t length = 0; check(EVP_DigestSignFinal(context.get(), nullptr, &length) > 0, "sign size");
    std::vector<unsigned char> der(length); check(EVP_DigestSignFinal(context.get(), der.data(), &length) > 0, "sign final");
    const unsigned char* input = der.data();
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> signature(d2i_ECDSA_SIG(nullptr, &input, length), ECDSA_SIG_free);
    check(signature != nullptr, "signature decode");
    const BIGNUM *r, *s; ECDSA_SIG_get0(signature.get(), &r, &s);
    std::vector<unsigned char> raw(64); BN_bn2binpad(r, raw.data(), 32); BN_bn2binpad(s, raw.data()+32, 32);
    return prefix+"."+body+"."+b64(raw, true);
}
static void write(const std::filesystem::path& file, const Json& value) { std::ofstream out(file); out << value.dump(); check(out.good(), "write fixture"); }

int main() {
    auto directory = std::filesystem::temp_directory_path() / ("pc-cache-trust-"+std::to_string(std::random_device{}())+"-"+std::to_string(std::random_device{}()));
    bool created = false;
    try {
        created = std::filesystem::create_directory(directory);
        check(created, "create isolated fixture");
        auto trusted = pair(), attacker = pair();
        const std::string key = "PERMIT-CACHE-TEST", product = "3c127b6d-0723-4215-9a39-a13cfd838011";
        permitcore::PermitClient client("http://127.0.0.1:1", 1, true, {pin(trusted.get())}, directory.string(), " DEVICE ");
        const auto grace_file = directory / (".permitcore_cache_v2_"+hash(key));
        const auto offline_file = directory / (".permitcore_offline_v2_"+hash("device"));
        Json proof{{"version",1},{"licenseKeySha256",hash(key)},{"productId",product},{"deviceId","device"},
            {"deviceActivated",true},{"nodeLocked",true},{"isValid",true},{"validUntil","2099-01-01T00:00:00Z"}};
        auto store = [&](const Json& p, EVP_PKEY* signer) { write(grace_file, Json{{"token",sign("pc_grace_v1",p,signer)},{"publicKey",pin(signer)}}); };
        store(proof, trusted.get());
        check(client.validate(key,"",product).is_valid, "valid pinned grace");
        permitcore::ActivateOptions options; options.expected_product_id = product;
        check(client.activate(key,options).is_valid, "valid pinned activation");
        for (const auto& field : {"licenseKeySha256","productId","deviceId","deviceActivated","validUntil","isValid"}) {
            auto invalid = proof;
            if (std::string(field) == "deviceActivated") invalid[field] = false;
            else invalid[field] = "wrong";
            store(invalid,trusted.get());
            check(!client.validate(key,"",product).is_valid, std::string("invalid context: ")+field);
            check(!client.activate(key,options).is_valid, std::string("invalid activation context: ")+field);
        }
        store(proof,attacker.get()); check(!client.validate(key).is_valid,"cache-supplied key trusted");
        store(proof,trusted.get());
        permitcore::PermitClient unpinned("http://127.0.0.1:1",1,true,{},directory.string(),"device");
        check(!unpinned.validate(key).is_valid,"missing pins authorized");
        permitcore::PermitClient rotation("http://127.0.0.1:1",1,true,{pin(attacker.get()),pin(trusted.get())},directory.string(),"device");
        check(rotation.validate(key).is_valid,"rotation pin rejected");
        Json manual{{"version",1},{"deviceId","device"},{"productId",product},{"expiresAt","2099-01-01T00:00:00Z"}};
        auto token = sign("pc_offline_v1",manual,trusted.get());
        check(client.activate_offline(token,"",product).is_valid,"manual token rejected");
        std::ifstream file(offline_file); Json entry; file >> entry;
        check(entry == Json{{"token",token}},"original token not preserved");
        check(client.validate_offline("",product).is_valid,"manual cache rejected");
        check(!client.validate_offline("","other").is_valid,"wrong product authorized");
        write(offline_file,manual); check(!client.validate_offline().is_valid,"decoded payload authorized");
        write(offline_file,Json{{"token",sign("pc_offline_v1",manual,attacker.get())},{"publicKey",pin(attacker.get())}});
        check(!client.validate_offline().is_valid,"manual cache key trusted");
        for (const auto& date : {"bad","2099-02-30T00:00:00Z","2099-01-01T99:00:00Z","2099-01-01T00:00:00junk"}) {
            manual["expiresAt"] = date;
            check(!client.activate_offline(sign("pc_offline_v1",manual,trusted.get())).is_valid,"malformed deadline authorized");
        }
        std::filesystem::remove_all(directory);
        std::cout << "Cache trust and context checks passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        // Only this process's freshly created, uniquely named fixture directory.
        if (created) std::filesystem::remove_all(directory);
        return 1;
    }
}
