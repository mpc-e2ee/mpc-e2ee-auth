#ifndef SIGNAL_SERVER_TEST_HPP
#define SIGNAL_SERVER_TEST_HPP

#include "Signal/signal_server.hpp"
#include "Signal/signal_ag2pc_preprocessing.hpp"
#include "Signal/signal_ag2pc_primitives.hpp"
#include "Signal/signal_authn_request.hpp"

class SignalServerTest
{
public:
    void run_test_srauthn(int argc, const char** argv, int current_id)
    {
        #ifdef SIGNAL_TIMER_MODE
            double offline_phase_seconds = 0;
            double session_setup_seconds = 0;
            double commitment_seconds = 0;
            double sendmsg_seconds = 0;
            double setup_sender_seconds = 0;
            double sratchet_seconds = 0;
            double setup_encrypt_seconds = 0;
        #endif

        printf("Start with id %d\n", current_id);
        SignalExternalClient client_conn_threshold_sign(current_id, SIGNAL_SIGN_CLIENT_BASE_PORT);
        SigningRequestAuthnClientInputMessage client_input_msg;

        // receive input from client
        {
            octetStream os;
            client_conn_threshold_sign.receive_from_client(os);
            client_input_msg.unpack(os);
            printf("Received client input message:\n");
            client_input_msg.print();
        }

        #ifdef SIGNAL_TIMER_MODE
            // Client connection setup and input reception are infrastructure,
            // not protocol: the total timer starts only once they are done.
            SignalTimer total_timer;
        #endif

        int main_server_1 = mpz2int(client_input_msg.main_server_1);
        int main_server_2 = mpz2int(client_input_msg.main_server_2);
        int backup_server = mpz2int(client_input_msg.backup_server);
        if (main_server_1 < 0 || main_server_1 > 2 ||
            main_server_2 < 0 || main_server_2 > 2 ||
            backup_server < 0 || backup_server > 2 ||
            main_server_1 == main_server_2 ||
            main_server_1 == backup_server || main_server_2 == backup_server)
            throw std::runtime_error("invalid SRAuthn server role assignment");
        bool is_main = current_id == main_server_1 || current_id == main_server_2;
        bool is_backup = current_id == backup_server;

        if (is_main)
        {
            printf("role: main node\n");
            int signal_partner_id =
                current_id == main_server_1 ? main_server_2 : main_server_1;
            int player_id = (current_id > signal_partner_id) ? 1 : 0;

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer offline_timer;
            #endif

            preprocess_signal_ag2pc(
                player_id,
                SignalAg2pcWorkflow::SigningRequestAuthentication);
            SignalServer signal_server(argc, argv, player_id, 0);

            #ifdef SIGNAL_TIMER_MODE
                // Same offline scope as run_test_authn: the timer is frozen
                // right after the SignalServer constructor, so commitment
                // generation and SetupSender below count as online time.
                offline_timer.stop_and_print("[server] offline phase");
                offline_phase_seconds = offline_timer.elapsed_seconds();
            #endif

            mpz_t r_share, commitment;
            mpz_inits(r_share, commitment, NULL);
            generate_random_mpz(r_share, 16);

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer commitment_timer;
            #endif

            SignalEmpCommit emp_commit(
                player_id, SIGNAL_EMP_COMMIT_PORT);
            emp_commit.commit_srauthn_message_local(
                client_input_msg.sid,
                client_input_msg.req,
                r_share,
                commitment,
                128);

            #ifdef SIGNAL_TIMER_MODE
                commitment_timer.stop_and_print(
                    "[server] generate commitment");
                commitment_seconds =
                    commitment_timer.elapsed_seconds();
            #endif

            {
                SignalExternalClient commit_server_conn(
                    player_id,
                    SIGNAL_AUTHN_BACKUP_BASE_PORT);
                octetStream os;
                pack_mpz(client_input_msg.sid, os);
                pack_mpz(commitment, os);
                commit_server_conn.send_to_client(os);
            }

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer session_setup_timer;
            #endif

            signal_server.setup_sender();

            #ifdef SIGNAL_TIMER_MODE
                session_setup_timer.stop_and_print(
                    "[server] session setup (SetupSender)");
                session_setup_seconds =
                    session_setup_timer.elapsed_seconds();
                setup_sender_seconds = signal_server.setup_sender_seconds;
            #endif

            client_input_msg.print();
            #ifdef SIGNAL_DEBUG_MODE
                print_mid_hex("r_share", r_share, 16);
                print_mid_hex("commitment", commitment, 32);
            #endif

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer send_timer;
            #endif

            signal_server.send_srauthn_message(
                client_input_msg.sid, client_input_msg.req, r_share);

            #ifdef SIGNAL_TIMER_MODE
                send_timer.stop_and_print("[server] send message");
                sendmsg_seconds = send_timer.elapsed_seconds();
                sratchet_seconds = signal_server.sratchet_seconds;
                setup_encrypt_seconds = signal_server.setup_encrypt_seconds;
            #endif

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer verify_commit_timer;
            #endif

            // Receive the signing request and reconstructed r from the client.
            mpz_t returned_sid, returned_req, r;
            mpz_inits(returned_sid, returned_req, r, NULL);
            {
                octetStream os;
                client_conn_threshold_sign.receive_from_client(os);
                unpack_mpz(returned_sid, os);
                unpack_mpz(returned_req, os);
                unpack_mpz(r, os);
                #ifdef SIGNAL_DEBUG_MODE
                    print_mid_hex("returned req", returned_req, 16);
                    print_mid_hex("r", r, 16);
                #endif
            }

            if (mpz_cmp(returned_sid, client_input_msg.sid) != 0)
                throw std::runtime_error("SRAuthn session id does not match stored value");
            if (mpz_cmp(returned_req, client_input_msg.req) != 0)
                throw std::runtime_error("signing request does not match stored value");
            if (!verify_srauthn_commitment(
                    client_input_msg.sid, client_input_msg.req, r, commitment))
                throw std::runtime_error("commitment verification failed");
            printf("# Commitment verified successfully\n");

            #ifdef SIGNAL_TIMER_MODE
                verify_commit_timer.stop_and_print("[e2e] verify commitment");
            #endif

            mpz_clears(
                r_share, commitment, returned_sid, returned_req, r, NULL);
        }
        else if (is_backup)
        {
            printf("role: backup server\n");
            std::vector<std::string> hosts(2, "127.0.0.1");
            MultiServerExternalClient commit_client_conn(
                2, 2, SIGNAL_AUTHN_BACKUP_BASE_PORT, hosts);

            mpz_t sid_partner_1, sid_partner_2;
            mpz_t commitment_partner_1, commitment_partner_2;
            mpz_inits(sid_partner_1, sid_partner_2,
                      commitment_partner_1, commitment_partner_2, NULL);

            // Receive the commitment produced by the two-party Commit functionality.
            {
                octetStream os;
                commit_client_conn.receive_from(0, os);
                unpack_mpz(sid_partner_1, os);
                unpack_mpz(commitment_partner_1, os);
            }
            {
                octetStream os;
                commit_client_conn.receive_from(1, os);
                unpack_mpz(sid_partner_2, os);
                unpack_mpz(commitment_partner_2, os);
            }

            #ifdef SIGNAL_DEBUG_MODE
                print_mid_hex("commitment from partner 1", commitment_partner_1, 32);
                print_mid_hex("commitment from partner 2", commitment_partner_2, 32);
            #endif

            if (mpz_cmp(sid_partner_1, sid_partner_2) != 0 ||
                mpz_cmp(sid_partner_1, client_input_msg.sid) != 0)
                throw std::runtime_error("session ids from SRAuthn parties do not match");
            if (mpz_cmp(commitment_partner_1, commitment_partner_2) != 0)
                throw std::runtime_error("commitments from two partners do not match");

            mpz_t commitment, returned_sid, returned_req, r;
            mpz_inits(commitment, returned_sid, returned_req, r, NULL);
            mpz_set(commitment, commitment_partner_1);

            // Receive the signing request and reconstructed r from the client.
            {
                octetStream os;
                client_conn_threshold_sign.receive_from_client(os);
                unpack_mpz(returned_sid, os);
                unpack_mpz(returned_req, os);
                unpack_mpz(r, os);
                #ifdef SIGNAL_DEBUG_MODE
                    print_mid_hex("returned req", returned_req, 16);
                    print_mid_hex("r", r, 16);
                #endif
            }

            if (mpz_cmp(returned_sid, client_input_msg.sid) != 0)
                throw std::runtime_error("SRAuthn session id does not match stored value");
            if (mpz_cmp(returned_req, client_input_msg.req) != 0)
                throw std::runtime_error("signing request does not match stored value");
            if (!verify_srauthn_commitment(
                    client_input_msg.sid, client_input_msg.req, r, commitment))
                throw std::runtime_error("commitment verification failed");
            printf("# Commitment verified successfully\n");

            mpz_clears(sid_partner_1, sid_partner_2,
                       commitment_partner_1, commitment_partner_2,
                       commitment, returned_sid, returned_req, r, NULL);
        }
        else
        {
            throw std::runtime_error("current server is not in the selected SRAuthn server set");
        }

        #ifdef SIGNAL_TIMER_MODE
            total_timer.stop_and_print("[server] total");
            if (is_main)
            {
                // Unified timing report (same three lines, same order and
                // location as the benchmark program): offline + online = total.
                double total_phase_seconds = total_timer.elapsed_seconds();
                double online_phase_seconds =
                    total_phase_seconds - offline_phase_seconds;
                printf("[offline time] %f seconds\n", offline_phase_seconds);
                printf("[online time] %f seconds\n", online_phase_seconds);
                // Serial online sub-phases before end-to-end verification.
                printf("[session setup time] %f seconds\n", session_setup_seconds);
                printf("[setup sender time] %f seconds\n", setup_sender_seconds);
                printf("[commitment time] %f seconds\n", commitment_seconds);
                printf("[sendmsg time] %f seconds\n", sendmsg_seconds);
                printf("[sratchet time] %f seconds\n", sratchet_seconds);
                printf("[setup encrypt time] %f seconds\n", setup_encrypt_seconds);
                printf("[total time] %f seconds\n", total_phase_seconds);
            }
        #endif
    }

    void run_test_authn(int argc, const char** argv, int current_id)
    {
        #ifdef SIGNAL_TIMER_MODE
            double offline_phase_seconds = 0;
            double session_setup_seconds = 0;
            double auth_prf_seconds = 0;
            double sendmsg_seconds = 0;
            double setup_sender_seconds = 0;
            double sratchet_seconds = 0;
            double setup_encrypt_seconds = 0;
        #endif

        printf("Start with id %d\n", current_id);
        SignalExternalClient client_conn_threshold_sign(current_id, SIGNAL_SIGN_CLIENT_BASE_PORT);
        AuthenticationClientInputMessage client_input_msg;

        {
            octetStream os;
            client_conn_threshold_sign.receive_from_client(os);
            client_input_msg.unpack(os, current_id);
            printf("Received client input message:\n");
            client_input_msg.print();
        }

        #ifdef SIGNAL_TIMER_MODE
            // Client connection setup and input reception are infrastructure,
            // not protocol: the total timer starts only once they are done.
            SignalTimer total_timer;
        #endif

        int main_server_1 = mpz2int(client_input_msg.main_server_1);
        int main_server_2 = mpz2int(client_input_msg.main_server_2);
        int backup_server = mpz2int(client_input_msg.backup_server);
        if (main_server_1 < 0 || main_server_1 > 2 ||
            main_server_2 < 0 || main_server_2 > 2 ||
            backup_server < 0 || backup_server > 2 ||
            main_server_1 == main_server_2 ||
            main_server_1 == backup_server || main_server_2 == backup_server)
            throw std::runtime_error("invalid authentication server role assignment");
        bool is_main = current_id == main_server_1 || current_id == main_server_2;
        bool is_backup = current_id == backup_server;

        if (is_main)
        {
            printf("role: main node\n");
            int signal_partner_id =
                current_id == main_server_1 ? main_server_2 : main_server_1;
            int player_id = (current_id > signal_partner_id) ? 1 : 0;

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer offline_timer;
            #endif

            preprocess_signal_ag2pc(
                player_id, SignalAg2pcWorkflow::Authentication);
            SignalServer signal_server(argc, argv, player_id, 0);

            #ifdef SIGNAL_TIMER_MODE
                offline_timer.stop_and_print("[server] offline phase");
                offline_phase_seconds = offline_timer.elapsed_seconds();
                SignalTimer session_setup_timer;
            #endif

            signal_server.setup_sender();

            #ifdef SIGNAL_TIMER_MODE
                session_setup_timer.stop_and_print(
                    "[server] session setup (SetupSender)");
                session_setup_seconds =
                    session_setup_timer.elapsed_seconds();
                setup_sender_seconds = signal_server.setup_sender_seconds;
            #endif

            SignalExternalClient backup_comm_server_conn(
                player_id, SIGNAL_AUTHN_BACKUP_BASE_PORT);

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer auth_prf_timer;
            #endif

            mpz_t r_share, expected_pi, pi_backup_share;
            mpz_inits(r_share, expected_pi, pi_backup_share, NULL);
            generate_random_mpz(r_share, 16);

            int alice_server = std::min(main_server_1, main_server_2);
            int bob_server = std::max(main_server_1, main_server_2);
            SignalEmpPrf emp_prf(player_id, SIGNAL_EMP_PRF_PORT);
            emp_prf.generate_authn_credentials(
                client_input_msg.nonce,
                r_share,
                alice_server,
                bob_server,
                backup_server,
                expected_pi,
                pi_backup_share);

            #ifdef SIGNAL_TIMER_MODE
                auth_prf_timer.stop_and_print(
                    "[server] auth prf setup");
                auth_prf_seconds =
                    auth_prf_timer.elapsed_seconds();
            #endif

            {
                octetStream os;
                pack_mpz(client_input_msg.sid, os);
                pack_mpz(client_input_msg.id, os);
                pack_mpz(pi_backup_share, os);
                backup_comm_server_conn.send_to_client(os);

                #ifdef SIGNAL_DEBUG_MODE
                    print_mid_hex("pi_backup_share", pi_backup_share, 32);
                #endif
            }

            client_input_msg.print();
            #ifdef SIGNAL_DEBUG_MODE
                print_mid_hex("nonce_c_share", client_input_msg.nonce, 16);
                print_mid_hex("r_share", r_share, 16);
                print_mid_hex("expected_pi", expected_pi, 32);
            #endif

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer send_timer;
            #endif

            signal_server.send_auth_message(
                client_input_msg.sid,
                client_input_msg.id,
                client_input_msg.nonce,
                r_share);

            #ifdef SIGNAL_TIMER_MODE
                send_timer.stop_and_print("[server] send message");
                sendmsg_seconds = send_timer.elapsed_seconds();
                sratchet_seconds = signal_server.sratchet_seconds;
                setup_encrypt_seconds = signal_server.setup_encrypt_seconds;
            #endif

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer verify_prf_timer;
            #endif

            // receive pi
            mpz_t returned_sid, pi;
            mpz_inits(returned_sid, pi, NULL);
            {
                octetStream os;
                client_conn_threshold_sign.receive_from_client(os);
                unpack_mpz(returned_sid, os);
                unpack_mpz(pi, os);
                #ifdef SIGNAL_DEBUG_MODE
                    print_mid_hex("pi", pi, 32);
                #endif
            }

            if (mpz_cmp(returned_sid, client_input_msg.sid) != 0)
                throw std::runtime_error("authentication session id does not match");
            if (mpz_cmp(pi, expected_pi) != 0)
                throw std::runtime_error("authentication PRF verification failed");
            printf("# Authentication PRF verified successfully\n");

            #ifdef SIGNAL_TIMER_MODE
                verify_prf_timer.stop_and_print("[e2e] verify auth prf");
            #endif

            mpz_clears(
                r_share, expected_pi, pi_backup_share,
                returned_sid, pi, NULL);
        }
        else if (is_backup)
        {
            printf("role: backup server\n");
            std::vector<std::string> hosts(2, "127.0.0.1");
            MultiServerExternalClient backup_comm_client_conn(
                2, 2, SIGNAL_AUTHN_BACKUP_BASE_PORT, hosts);

            mpz_t sid_1, sid_2, id_1, id_2;
            mpz_t pi_backup_share_1, pi_backup_share_2, pi_backup;
            mpz_inits(sid_1, sid_2, id_1, id_2,
                      pi_backup_share_1, pi_backup_share_2, pi_backup, NULL);

            {
                octetStream os;
                backup_comm_client_conn.receive_from(0, os);
                unpack_mpz(sid_1, os);
                unpack_mpz(id_1, os);
                unpack_mpz(pi_backup_share_1, os);
            }
            {
                octetStream os;
                backup_comm_client_conn.receive_from(1, os);
                unpack_mpz(sid_2, os);
                unpack_mpz(id_2, os);
                unpack_mpz(pi_backup_share_2, os);
            }

            if (mpz_cmp(sid_1, sid_2) != 0 ||
                mpz_cmp(sid_1, client_input_msg.sid) != 0)
                throw std::runtime_error("authentication session ids do not match");
            if (mpz_cmp(id_1, id_2) != 0 ||
                mpz_cmp(id_1, client_input_msg.id) != 0)
                throw std::runtime_error("authentication identities do not match");

            mpz_add(pi_backup, pi_backup_share_1, pi_backup_share_2);
            mpz_mod_2exp(pi_backup, pi_backup, 256);

            #ifdef SIGNAL_DEBUG_MODE
                print_mid_hex("pi_backup_share_1", pi_backup_share_1, 32);
                print_mid_hex("pi_backup_share_2", pi_backup_share_2, 32);
                print_mid_hex("pi_backup", pi_backup, 32);
            #endif

            mpz_t returned_sid, pi;
            mpz_inits(returned_sid, pi, NULL);
            {
                octetStream os;
                client_conn_threshold_sign.receive_from_client(os);
                unpack_mpz(returned_sid, os);
                unpack_mpz(pi, os);
                #ifdef SIGNAL_DEBUG_MODE
                    print_mid_hex("pi", pi, 32);
                #endif
            }

            if (mpz_cmp(returned_sid, client_input_msg.sid) != 0)
                throw std::runtime_error("authentication session id does not match");
            if (mpz_cmp(pi, pi_backup) != 0)
                throw std::runtime_error("backup authentication PRF verification failed");
            printf("# Backup authentication PRF verified successfully\n");

            mpz_clears(
                sid_1, sid_2, id_1, id_2,
                pi_backup_share_1, pi_backup_share_2,
                pi_backup, returned_sid, pi, NULL);
        }
        else
        {
            throw std::runtime_error("current server is not in the selected authentication server set");
        }

        #ifdef SIGNAL_TIMER_MODE
            total_timer.stop_and_print("[server] total");
            if (is_main)
            {
                // Unified timing report (same three lines, same order and
                // location as the benchmark program): offline + online = total.
                double total_phase_seconds = total_timer.elapsed_seconds();
                double online_phase_seconds =
                    total_phase_seconds - offline_phase_seconds;
                printf("[offline time] %f seconds\n", offline_phase_seconds);
                printf("[online time] %f seconds\n", online_phase_seconds);
                // Serial online sub-phases before end-to-end verification.
                printf("[session setup time] %f seconds\n", session_setup_seconds);
                printf("[setup sender time] %f seconds\n", setup_sender_seconds);
                printf("[auth prf time] %f seconds\n", auth_prf_seconds);
                printf("[sendmsg time] %f seconds\n", sendmsg_seconds);
                printf("[sratchet time] %f seconds\n", sratchet_seconds);
                printf("[setup encrypt time] %f seconds\n", setup_encrypt_seconds);
                printf("[total time] %f seconds\n", total_phase_seconds);
            }
        #endif
    }
};

#endif
