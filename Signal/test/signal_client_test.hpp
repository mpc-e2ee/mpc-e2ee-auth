#ifndef SIGNAL_CLIENT_TEST_HPP
#define SIGNAL_CLIENT_TEST_HPP

#include "Signal/signal_client.hpp"
#include "Signal/signal_authn_request.hpp"

// void test()
// {
//     ECElement::init();

//     std::vector<std::string> hosts(2, "127.0.0.1");
//     MultiServerExternalClient client(2, 2, SIGNAL_EXTERNAL_CLIENT_BASE_PORT, hosts);

//     ECElement::Scalar rchk_client;
//     ECElement rchpk_client;
//     generate_ec_key_pair(rchk_client, rchpk_client);

//     {
//         octetStream os;
//         rchpk_client.pack(os);
//         client.send_to_all_servers(os);
//     }

//     print_mid_hex("client sk", rchk_client, 64);
//     print_mid_hex("client pk", rchpk_client.x(), 64);

//     mpz_t rk, ck, mk;
//     mpz_inits(rk, ck, mk, NULL);

//     {
//         ECElement::Coordinate tmp;
//         generate_random_coordinate(tmp);
//         coordinate2mpz(tmp, rk);
//     }
//     {
//         ECElement::Coordinate tmp;
//         generate_random_coordinate(tmp);
//         coordinate2mpz(tmp, ck);
//     }
//     {
//         ECElement::Coordinate tmp;
//         generate_random_coordinate(tmp);
//         coordinate2mpz(tmp, mk);
//     }

//     MessageState msg_state(rk, ck, mk);

//     {
//         octetStream os;
//         pack_mpz(msg_state.rk, os);
//         client.send_to_all_servers(os);
//     }
//     {
//         octetStream os;
//         pack_mpz(msg_state.ck, os);
//         client.send_to_all_servers(os);
//     }
//     {
//         octetStream os;
//         pack_mpz(msg_state.mk, os);
//         client.send_to_all_servers(os);
//     }

//     print_mid_hex("rk", rk, 64);
//     print_mid_hex("ck", ck, 64);
//     print_mid_hex("mk", mk, 64);

//     ECElement rchpk_server;
//     {
//         octetStream os;
//         client.receive_from(0, os);
//         rchpk_server.unpack(os);
//     }

//     print_mid_hex("rchpk_server", rchpk_server.x(), 64);

//     {
//         ECElement shared_secret = rchpk_server * rchk_client;
//         print_mid_hex("shared secret", shared_secret.x(), 64);

//         mpz_t input_key_material, salt;
//         mpz_t rk1, ck1;
//         mpz_t next_ck, msg_key;
//         mpz_t nonce_counter;
//         mpz_t plaintext, aes_ciphertext, aes_mac;
//         mpz_t dec_plaintext, dec_mac;
//         mpz_inits(input_key_material, salt,
//                   rk1, ck1,
//                   next_ck, msg_key,
//                   nonce_counter,
//                   plaintext, aes_ciphertext, aes_mac,
//                   dec_plaintext, dec_mac,
//                   NULL);

//         shared_secret.x_ec_field(input_key_material);
//         mpz_set(salt, msg_state.rk);

//         print_mid_hex("input key material", input_key_material, 64);
//         print_mid_hex("salt", salt, 64);

//         hkdf_r(input_key_material, salt, rk1, ck1);
//         print_mid_hex("kdf_r result first half", rk1, 64);
//         print_mid_hex("kdf_r result second half", ck1, 64);

//         hkdf_m(ck1, next_ck, msg_key, mac_key);
//         print_mid_hex("hkdf_m ck_1", next_ck, 64);
//         print_mid_hex("hkdf_m mk", msg_key, 64);
//         print_mid_hex("hkdf_m mac_key", mac_key, 64);

//         mpz_set_str(nonce_counter, "00000000000000000000000000000001", 16);
//         print_mid_hex("ctr nonce_counter", nonce_counter, 32);
//         mpz_set_str(plaintext, "6bc1bee22e409f96e93d7e117393172a", 16);
//         print_mid_hex("aes plaintext", plaintext, 32);

//         encrypt_ctr(msg_key, mac_key, nonce_counter, plaintext, aes_ciphertext, aes_mac);
//         print_mid_hex("aes ciphertext", aes_ciphertext, 32);
//         print_mid_hex("aes mac", aes_mac, 16);

//         decrypt_ctr(msg_key, mac_key, nonce_counter, aes_ciphertext, dec_plaintext, dec_mac);
//         print_mid_hex("dec plaintext", dec_plaintext, 32);
//         print_mid_hex("dec recomputed mac", dec_mac, 16);

//         mpz_clears(dec_plaintext, dec_mac, NULL);

//         mpz_clears(input_key_material, salt,
//                    rk1, ck1,
//                    next_ck, msg_key,
//                    nonce_counter,
//                    plaintext, aes_ciphertext, aes_mac, NULL);
//     }

//     mpz_clears(rk, ck, mk, NULL);
//     ECElement::finish();
// }

// class TestSignalClient
// {
// public:
//     void run_test()
//     {
//         SignalClient client;
//         client.send_hello();

//         mpz_t c1, c2, c3, c4;
//         mpz_inits(c1, c2, c3, c4, NULL);

//         mpz_set_str(c1, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 16);
//         mpz_set_str(c2, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 16);
//         mpz_set_str(c3, "cccccccccccccccccccccccccccccccc", 16);
//         mpz_set_str(c4, "dddddddddddddddddddddddddddddddd", 16);

//         // Round 1: send 2, receive 2
//         client.send_message(c1);
//         client.send_message(c2);
//         client.recv_message();
//         client.recv_message();

//         // Round 2: send 2, receive 2
//         client.send_message(c3);
//         client.send_message(c4);
//         client.recv_message();
//         client.recv_message();

//         mpz_clears(c1, c2, c3, c4, NULL);
//     }
// };

class SignalClientTest
{
public:
    void run_test_srauthn(int main_server_1 = 0,
                          int main_server_2 = 1,
                          int backup_server = 2)
    {
        int this_client_id = 3; 
        int num_servers = 3;
        std::vector<std::string> hosts(num_servers, "127.0.0.1");
        MultiServerExternalClient server_conn_threshold_sign(
            this_client_id, num_servers, SIGNAL_SIGN_CLIENT_BASE_PORT, hosts);

        SigningRequestAuthnClientInputMessage client_input_msg(
            main_server_1, main_server_2, backup_server);
        for (int server_id = 0; server_id < num_servers; ++server_id)
        {
            octetStream os;
            client_input_msg.pack(os);
            server_conn_threshold_sign.send_to_server(server_id, os);
        }

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer offline_timer;
        #endif

        SignalClient signal_client;

        #ifdef SIGNAL_TIMER_MODE
            offline_timer.stop_and_print("[client] offline phase time");
        #endif

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer handshake_timer;
        #endif

        signal_client.recv_hello();

        #ifdef SIGNAL_TIMER_MODE
            handshake_timer.stop_and_print("[client] handshake phase time");
        #endif

        mpz_t verification_code, verification_code_sid;
        mpz_t verification_code_req, verification_code_r;
        mpz_inits(verification_code, verification_code_sid,
                  verification_code_req, verification_code_r, NULL);
        signal_client.recv_message(&verification_code);

        {
            Bytes ver_bytes = mpz_to_fixed_bytes(verification_code, 48);
            Bytes sid_bytes(ver_bytes.begin(), ver_bytes.begin() + 16);
            Bytes msg_bytes(ver_bytes.begin() + 16, ver_bytes.begin() + 32);
            Bytes r_bytes(ver_bytes.begin() + 32, ver_bytes.end());

            bytes_to_mpz(sid_bytes, verification_code_sid);
            bytes_to_mpz(msg_bytes, verification_code_req);
            bytes_to_mpz(r_bytes, verification_code_r);

            #ifdef SIGNAL_DEBUG_MODE
                print_mid_hex("verification_code req", verification_code_req, 16);
                print_mid_hex("verification_code r", verification_code_r, 16);
            #endif

            if (mpz_cmp(verification_code_sid, client_input_msg.sid) != 0)
                throw std::runtime_error("SRAuthn session id does not match intended value");
            if (mpz_cmp(verification_code_req, client_input_msg.req) != 0)
                throw std::runtime_error("signing request does not match intended value");
        }

        for (int i = 0; i < num_servers; i++)
        {
            octetStream os;
            pack_mpz(verification_code_sid, os);
            pack_mpz(verification_code_req, os);
            pack_mpz(verification_code_r, os);
            server_conn_threshold_sign.send_to_server(i, os);
        }

        mpz_clears(verification_code, verification_code_sid,
                   verification_code_req, verification_code_r, NULL);
    }

    void run_test_auth(int main_server_1 = 0,
                       int main_server_2 = 1,
                       int backup_server = 2)
    {
        int this_client_id = 3; 
        int num_servers = 3;
        std::vector<std::string> hosts(num_servers, "127.0.0.1");
        MultiServerExternalClient server_conn_threshold_sign(
            this_client_id, num_servers, SIGNAL_SIGN_CLIENT_BASE_PORT, hosts);
        mpz_t sid, id, server_1_nonce, server_2_nonce, nonce_c;
        mpz_inits(sid, id, server_1_nonce, server_2_nonce, nonce_c, NULL);
        generate_random_mpz(sid, 16);
        mpz_set_str(id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 16);

        {
            AuthenticationClientInputMessage client_input_msg(
                main_server_1, main_server_2, backup_server);
            mpz_set(client_input_msg.sid, sid);
            mpz_set(client_input_msg.id, id);
            client_input_msg.refresh_nonce();
            mpz_set(server_1_nonce, client_input_msg.nonce);
            octetStream os;
            client_input_msg.pack(os, true);
            server_conn_threshold_sign.send_to_server(main_server_1, os);
        }

        {
            AuthenticationClientInputMessage client_input_msg(
                main_server_1, main_server_2, backup_server);
            mpz_set(client_input_msg.sid, sid);
            mpz_set(client_input_msg.id, id);
            client_input_msg.refresh_nonce();
            mpz_set(server_2_nonce, client_input_msg.nonce);
            octetStream os;
            client_input_msg.pack(os, true);
            server_conn_threshold_sign.send_to_server(main_server_2, os);
        }

        {
            AuthenticationClientInputMessage client_input_msg(
                main_server_1, main_server_2, backup_server);
            mpz_set(client_input_msg.sid, sid);
            mpz_set(client_input_msg.id, id);
            octetStream os;
            client_input_msg.pack(os, false);
            server_conn_threshold_sign.send_to_server(backup_server, os);
        }

        mpz_add(nonce_c, server_1_nonce, server_2_nonce);
        mpz_mod_2exp(nonce_c, nonce_c, 128);

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer offline_timer;
        #endif

        SignalClient signal_client;

        #ifdef SIGNAL_TIMER_MODE
            offline_timer.stop_and_print("[client] offline phase time");
        #endif

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer handshake_timer;
        #endif

        signal_client.recv_hello();

        #ifdef SIGNAL_TIMER_MODE
            handshake_timer.stop_and_print("[client] handshake phase time");
        #endif

        mpz_t verification_code, verification_code_sid, verification_code_id;
        mpz_t verification_code_nonce_c, verification_code_r;
        mpz_inits(verification_code, verification_code_sid,
                  verification_code_id, verification_code_nonce_c,
                  verification_code_r, NULL);
        signal_client.recv_message(&verification_code);

        {
            Bytes ver_bytes = mpz_to_fixed_bytes(verification_code, 64);
            Bytes sid_bytes(ver_bytes.begin(), ver_bytes.begin() + 16);
            Bytes id_bytes(ver_bytes.begin() + 16, ver_bytes.begin() + 32);
            Bytes nonce_bytes(ver_bytes.begin() + 32, ver_bytes.begin() + 48);
            Bytes r_bytes(ver_bytes.begin() + 48, ver_bytes.end());

            bytes_to_mpz(sid_bytes, verification_code_sid);
            bytes_to_mpz(id_bytes, verification_code_id);
            bytes_to_mpz(nonce_bytes, verification_code_nonce_c);
            bytes_to_mpz(r_bytes, verification_code_r);

            #ifdef SIGNAL_DEBUG_MODE
                print_mid_hex("verification_code nonce_c", verification_code_nonce_c, 16);
                print_mid_hex("verification_code r", verification_code_r, 16);
            #endif

            if (mpz_cmp(verification_code_sid, sid) != 0)
                throw std::runtime_error("authentication session id does not match expected value");
            if (mpz_cmp(verification_code_id, id) != 0)
                throw std::runtime_error("authentication identity does not match expected value");
            if (mpz_cmp(verification_code_nonce_c, nonce_c) != 0)
                throw std::runtime_error("authentication nonce does not match expected value");
        }

        for (int i = 0; i < num_servers; i++)
        {
            mpz_t pi;
            mpz_init(pi);
            compute_auth_prf(nonce_c, verification_code_r, i, pi);

            octetStream os;
            pack_mpz(verification_code_sid, os);
            pack_mpz(pi, os);
            server_conn_threshold_sign.send_to_server(i, os);
            #ifdef SIGNAL_DEBUG_MODE
                print_mid_hex("pi", pi, 32);
            #endif
            mpz_clear(pi);
        }

        mpz_clears(verification_code, verification_code_sid,
                   verification_code_id, verification_code_nonce_c,
                   verification_code_r, sid, id, server_1_nonce,
                   server_2_nonce, nonce_c, NULL);
    }

};

#endif
