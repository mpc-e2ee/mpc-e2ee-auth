#include "signal_client_test.hpp"

int main(int argc, const char** argv)
{
    SignalClientTest client_test;
    if (argc != 1 && argc != 4)
        throw std::invalid_argument(
            "usage: signal-srauthn-client-party.x [main1 main2 backup]");
    const int main1 = argc == 4 ? std::atoi(argv[1]) : 0;
    const int main2 = argc == 4 ? std::atoi(argv[2]) : 1;
    const int backup = argc == 4 ? std::atoi(argv[3]) : 2;
    client_test.run_test_srauthn(main1, main2, backup);
}
