#include "Signal/signal_utils.hpp"
#include "signal_phase_time_recv_server_test.hpp"

int main(int argc, const char** argv)
{
    int current_id = std::atoi(argv[1]);
    SignalPhaseTimeRecvServerTest server_test;
    server_test.run_test_phase_time(argc, argv, current_id);
}
