#include "permitcore/permit_client.hpp"
#include <iostream>
#include <iomanip>
#include <stdexcept>

int main(int argc, char** argv) {
    if (argc == 2 && std::string(argv[1]) == "configuration") {
        for (int retries : {-1, 6}) {
            try { permitcore::PermitClient invalid("https://sdk.example.invalid", 10, false, {}, "", "", retries); return 1; }
            catch (const std::invalid_argument&) {}
        }
        try { permitcore::PermitClient invalid("https://sdk.example.invalid", 0); return 1; }
        catch (const std::invalid_argument&) {}
        return 0;
    }
    if (argc != 5) return 2;
    permitcore::PermitClient client(argv[1], std::stol(argv[4]), false, {}, "", "qa-device", std::stoi(argv[3]));
    const std::string operation = argv[2];
    if (operation == "creditBalance" || operation == "creditConsume" || operation=="creditGrant" || operation=="creditReverse") {
        const auto result=operation=="creditBalance" ? client.get_credit_balance("QA-CREDIT-KEY") :
            operation=="creditGrant" ? client.grant_credits("QA-CREDIT-KEY",5,"qa-credit-request-0001","permit_credits_test_QA_SERVER_ONLY","qa_render") : operation=="creditReverse" ? client.reverse_credit_grant("QA-CREDIT-KEY","qa-credit-request-0001","permit_credits_test_QA_SERVER_ONLY") : client.consume_credits("QA-CREDIT-KEY",5,"qa-credit-request-0001","permit_credits_test_QA_SERVER_ONLY","qa_render");
        std::cout << "{\"allowed\":" << (result.allowed?"true":"false") << ",\"remaining\":" << result.remaining
            << ",\"allowanceRemaining\":" << result.allowance_remaining << ",\"topUpRemaining\":" << result.top_up_remaining
            << ",\"replayed\":" << (result.replayed?"true":"false") << ",\"periodEndsAt\":";
        if(result.period_ends_at)std::cout<<std::quoted(*result.period_ends_at);else std::cout<<"null";
        std::cout << ",\"errorCode\":" << std::quoted(result.error_code) << "}";
        return 0;
    }
    if(operation=="creditReference"){
        auto result=client.create_top_up_reference("QA-CREDIT-KEY","permit_credits_test_QA_SERVER_ONLY");
        std::cout<<"{\"allowed\":"<<(result.reference.empty()?"false":"true")<<",\"reference\":"<<std::quoted(result.reference)<<",\"expiresAt\":"<<std::quoted(result.expires_at)<<",\"errorCode\":"<<std::quoted(result.error_code)<<"}";return 0;
    }
    if (operation == "validate" || operation == "activate") {
        const auto result = operation == "validate" ? client.validate("QA-TRANSPORT-KEY") : client.activate("QA-TRANSPORT-KEY");
        std::cout << "{\"success\":" << (result.is_valid ? "true" : "false") << ",\"isOffline\":" << (result.is_offline ? "true" : "false") << ",\"errorCode\":" << std::quoted(result.error_code) << "}";
        return 0;
    }
    bool success = false;
    if (operation == "checkout") success = client.checkout("QA-TRANSPORT-KEY", "qa-device").success;
    else if (operation == "heartbeat") success = client.heartbeat("qa-token").success;
    else if (operation == "meter") success = client.try_meter("QA-TRANSPORT-KEY", "qa_export");
    else if (operation == "deactivate") success = client.deactivate("qa-tenant", "QA-TRANSPORT-KEY", "11111111-2222-3333-4444-555555555555");
    else if (operation == "checkin") success = client.try_checkin("qa-token");
    else return 2;
    std::cout << "{\"success\":" << (success ? "true" : "false") << "}";
}
