#ifndef SIGNAL_PHASE_TIME_RECV_SERVER_TEST_HPP
#define SIGNAL_PHASE_TIME_RECV_SERVER_TEST_HPP

#include "Signal/signal_server.hpp"
#include "Signal/signal_ag2pc_preprocessing.hpp"

class SignalPhaseTimeRecvServerTest
{
public:
    void run_test_phase_time(int argc, const char** argv, int current_id)
    {
        printf("=== Phase-Time (SetupReceiver) Server Test (id=%d) ===\n", current_id);

        int signal_partner_id = (current_id == 0) ? 1 : 0;
        int player_id = (current_id > signal_partner_id) ? 1 : 0;

        // Offline phase (MPC setup)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer offline_timer;
        #endif

        preprocess_signal_ag2pc(
            player_id, SignalAg2pcWorkflow::PhaseReceive);
        SignalServer signal_server(argc, argv, player_id, 0);

        #ifdef SIGNAL_TIMER_MODE
            offline_timer.stop_and_print("[server] offline phase");
        #endif

        // Phase 1: SetupReceiver
        // Server acts as RECEIVER: sets ck_r, ck_s
        // Pairs with client send_hello at network level.
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer setup_receiver_timer;
        #endif

        signal_server.setup_receiver();

        #ifdef SIGNAL_TIMER_MODE
            setup_receiver_timer.stop_and_print("[server] SetupReceiver");
        #endif

        // Phase 2: recv_message → SRatchet_recv + MPC Decrypt
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer recv_msg_timer;
        #endif

        signal_server.recv_message();

        #ifdef SIGNAL_TIMER_MODE
            recv_msg_timer.stop_and_print("[server] recv_message (SRatchet_recv + Decrypt)");
        #endif

        printf("=== Phase-Time (SetupReceiver) Server Test Complete ===\n");
    }
};

#endif
