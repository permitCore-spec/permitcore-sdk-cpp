#include <permitcore/permit_client.hpp>
#include <iostream>

int main() {
    permitcore::PermitClient client("https://api.yourapp.com");

    try {
        // ── Validate ──────────────────────────────────────────────────────────
        auto result = client.validate("PERMIT-XXXX-XXXX-XXXX-XXXX", "2.3.1");
        if (result.is_valid) {
            std::cout << "License valid! Product: " << result.product_name << "\n";
            std::cout << "Remaining activations: " << result.remaining_activations << "\n";
        } else {
            std::cout << "License invalid: " << result.message << "\n";
        }

        // ── Activate ──────────────────────────────────────────────────────────
        permitcore::ActivateOptions opts;
        opts.device_id   = "sha256-of-hardware-fingerprint";
        opts.device_name = "My-Workstation";
        opts.version     = "2.3.1";
        auto act = client.activate("PERMIT-XXXX-XXXX-XXXX-XXXX", opts);
        if (act.is_valid) {
            std::cout << "Activated successfully.\n";
        }

        // ── Meter ─────────────────────────────────────────────────────────────
        auto meter = client.meter("PERMIT-XXXX-XXXX-XXXX-XXXX", "export", 1);
        if (meter.recorded) {
            std::cout << "Usage event recorded.\n";
        }

    } catch (const permitcore::PermitException& e) {
        std::cerr << "PermitCore error: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
