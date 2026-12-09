#ifndef SIGNAL_PHASE_TIME_CLIENT_TEST_HPP
#define SIGNAL_PHASE_TIME_CLIENT_TEST_HPP

#include "Signal/signal_client.hpp"

class SignalPhaseTimeClientTest
{
public:
    void run_test_phase_time()
    {
        printf("=== Phase-Time Client Test ===\n");

        // Offline phase
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer offline_timer;
        #endif

        SignalClient signal_client;

        #ifdef SIGNAL_TIMER_MODE
            offline_timer.stop_and_print("[client] offline phase");
        #endif

        // Phase 1: SetupReceiver (recv_hello)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer setup_receiver_timer;
        #endif

        signal_client.recv_hello();

        #ifdef SIGNAL_TIMER_MODE
            setup_receiver_timer.stop_and_print("[client] SetupReceiver (recv_hello)");
        #endif

        // Phase 2: recv_message → SRatchet_recv + Decrypt
        // Note: Only server→client direction works after send_hello/recv_hello.
        // Client's ck_s is not set by recv_hello, so client cannot send.
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer recv_msg_timer;
        #endif

        signal_client.recv_message();

        #ifdef SIGNAL_TIMER_MODE
            recv_msg_timer.stop_and_print("[client] recv_message (SRatchet_recv + Decrypt)");
        #endif

        printf("=== Phase-Time Client Test Complete ===\n");
    }
};

#endif
