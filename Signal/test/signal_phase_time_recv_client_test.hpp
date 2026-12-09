#ifndef SIGNAL_PHASE_TIME_RECV_CLIENT_TEST_HPP
#define SIGNAL_PHASE_TIME_RECV_CLIENT_TEST_HPP

#include "Signal/signal_client.hpp"

class SignalPhaseTimeRecvClientTest
{
public:
    void run_test_phase_time()
    {
        printf("=== Phase-Time (SetupReceiver) Client Test ===\n");

        // Offline phase
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer offline_timer;
        #endif

        SignalClient signal_client;

        #ifdef SIGNAL_TIMER_MODE
            offline_timer.stop_and_print("[client] offline phase");
        #endif

        // Phase 1: SetupSender (send_hello)
        // Client acts as SENDER: sets ck_s, mk_s, mac_key_s
        // Pairs with server recv_hello at network level.
        signal_client.send_hello();

        // Phase 2: send_message (for server MPC Decrypt measurement)
        {
            mpz_t plaintext;
            mpz_init(plaintext);
            mpz_set_str(plaintext, "deadbeefdeadbeefdeadbeefdeadbeef", 16);
            signal_client.send_message(plaintext);
            mpz_clear(plaintext);
        }

        printf("=== Phase-Time (SetupReceiver) Client Test Complete ===\n");
    }
};

#endif
