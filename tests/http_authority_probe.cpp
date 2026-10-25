#include "permitcore/permit_client.hpp"
#include <iomanip>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    permitcore::PermitClient client(argv[1], 10, false);
    permitcore::ValidateResult result;
    if (std::string(argv[2]) == "validate") {
        result = client.validate("QA-HTTP-REJECTED");
    } else if (std::string(argv[2]) == "activate") {
        permitcore::ActivateOptions options;
        options.device_id = "qa-device";
        result = client.activate("QA-HTTP-REJECTED", options);
    } else return 2;
    std::cout << "{\"isValid\":" << (result.is_valid ? "true" : "false")
              << ",\"isOffline\":" << (result.is_offline ? "true" : "false")
              << ",\"errorCode\":" << std::quoted(result.error_code) << "}\n";
}
