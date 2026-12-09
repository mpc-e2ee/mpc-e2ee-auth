#ifndef SIGNAL_PHASE_TIME_SERVER_TEST_HPP
#define SIGNAL_PHASE_TIME_SERVER_TEST_HPP

#include "Signal/signal_server.hpp"
#include "Signal/signal_ag2pc_preprocessing.hpp"

class SignalPhaseTimeServerTest
{
public:
    void run_test_phase_time(int argc, const char** argv, int current_id)
    {
        printf("=== Phase-Time Server Test (id=%d) ===\n", current_id);

        int signal_partner_id = (current_id == 0) ? 1 : 0;
        int player_id = (current_id > signal_partner_id) ? 1 : 0;

        // Offline phase (MPC setup)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer offline_timer;
        #endif

        preprocess_signal_ag2pc(
            player_id, SignalAg2pcWorkflow::PhaseSend);
        SignalServer signal_server(argc, argv, player_id, 0);

        #ifdef SIGNAL_TIMER_MODE
            offline_timer.stop_and_print("[server] offline phase");
        #endif

        // Phase 1: SetupSender
        // Pairs with client recv_hello at network level.
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer setup_sender_timer;
        #endif

        signal_server.setup_sender();

        #ifdef SIGNAL_TIMER_MODE
            setup_sender_timer.stop_and_print("[server] SetupSender");
        #endif

        // Phase 2: send_message → SRatchet_send + Encrypt
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer send_msg_timer;
        #endif

        {
            mpz_t plaintext;
            mpz_init(plaintext);
            mpz_set_str(plaintext, "deadbeefdeadbeefdeadbeefdeadbeef", 16);
            signal_server.send_message(plaintext);
            mpz_clear(plaintext);
        }

        #ifdef SIGNAL_TIMER_MODE
            send_msg_timer.stop_and_print("[server] send_message (SRatchet_send + Encrypt)");
        #endif

        printf("=== Phase-Time Server Test Complete ===\n");
    }
};

#endif
