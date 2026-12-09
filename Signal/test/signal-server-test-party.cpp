#include "Signal/signal_utils.hpp"
#include "signal_server_test.hpp"

int main(int argc, const char** argv)
{
    int current_id = std::atoi(argv[1]);
    SignalServerTest server_test;
    server_test.run_test_authn(argc, argv, current_id);
    // server_test.run_test_srauthn(argc, argv, current_id);
}
