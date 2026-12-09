#ifndef SIGNAL_CLIENT_HPP
#define SIGNAL_CLIENT_HPP

#include "signal_utils.hpp"
#include "signal_external_client.hpp"
#include "signal_ecdsa.hpp"

#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>


class MessageState
{
public:
    mpz_t rk, ck, mk;
    cpShare rk_share, ck_share, mk_share;

    MessageState()
    {
        mpz_inits(rk, ck, mk, NULL);
    }

    MessageState(mpz_t& _rk, mpz_t& _ck, mpz_t& _mk)
    {
        mpz_init_set(rk, _rk);
        mpz_init_set(ck, _ck);
        mpz_init_set(mk, _mk);
    }

    ~MessageState()
    {
        mpz_clears(rk, ck, mk, NULL);
    }
};


class ClientSignalInitialPrivateKeys
{
public:
    ECElement::Scalar ik;
    ECElement::Scalar prek;
    vector<ECElement::Scalar> epreks;

    ClientSignalInitialPrivateKeys()
    {
        generate_random_scalar(ik);
        generate_random_scalar(prek);
        epreks.resize(NUM_PREP_KEYS);
        for (auto& x : epreks)
            generate_random_scalar(x);
    }

    SignalInitialPublicKeys get_public_keys() const
    {
        SignalInitialPublicKeys public_keys;
        public_keys.ipk = ECElement(ik);
        public_keys.prepk = ECElement(prek);
        public_keys.eprepks.resize(NUM_PREP_KEYS);
        for (size_t i = 0; i < NUM_PREP_KEYS; i++)
            public_keys.eprepks[i] = ECElement(epreks[i]);
        public_keys.refresh_montgomery_from_edwards();

        Bytes prepk_msg = montgomery_public_key_bytes(public_keys.prepk_mont);
        public_keys.prepk_sig = sign_ecdsa_local(prepk_msg.data(), prepk_msg.size(), ik);

        return public_keys;
    }
};

class SignalClient
{
public:
    std::unique_ptr<ClientSignalInitialPrivateKeys> initial_keys;
    std::unique_ptr<SignalInitialPublicKeys> initial_public_keys;
    std::unique_ptr<SignalInitialPublicKeys> server_initial_public_keys;
    std::unique_ptr<MultiServerExternalClient> client_connection;

    std::unique_ptr<ECElement::Scalar> ek;
    std::unique_ptr<ECElement::Scalar> rchk;
    std::unique_ptr<ECElement> epk;
    std::unique_ptr<ECElement> rchpk;
    std::unique_ptr<MontgomeryPoint> server_rchpk;
    std::unique_ptr<MontgomeryPoint> server_epk;
    mpz_t rk;
    mpz_t ck_s, mk_s, mac_key_s;   // sending chain
    mpz_t ck_r, mk_r, mac_key_r;   // receiving chain
    bool sending_status = true;

    SignalClient(int _client_id = 2, int _num_servers = 2)
    {
        ECElement::init();
        mpz_inits(rk, ck_s, mk_s, mac_key_s, ck_r, mk_r, mac_key_r, NULL);

        initial_keys = std::make_unique<ClientSignalInitialPrivateKeys>();
        initial_public_keys =
            std::make_unique<SignalInitialPublicKeys>(initial_keys->get_public_keys());
        server_initial_public_keys = std::make_unique<SignalInitialPublicKeys>();

        std::vector<std::string> hosts(_num_servers, "127.0.0.1");
        client_connection =
            std::make_unique<MultiServerExternalClient>(
                _client_id, _num_servers, SIGNAL_EXTERNAL_CLIENT_BASE_PORT, hosts);

        ek = std::make_unique<ECElement::Scalar>();
        rchk = std::make_unique<ECElement::Scalar>();
        generate_random_scalar(*ek);
        generate_random_scalar(*rchk);
        epk = std::make_unique<ECElement>(*ek);
        rchpk = std::make_unique<ECElement>(*rchk);
        server_rchpk = std::make_unique<MontgomeryPoint>();
        server_epk = std::make_unique<MontgomeryPoint>();
        ECElement::Scalar tmp;
        generate_random_scalar(tmp);
        *server_rchpk = MontgomeryPoint::from_edwards(ECElement(tmp));
        *server_epk = MontgomeryPoint::from_edwards(ECElement(tmp));
    }

    ~SignalClient()
    {
        mpz_clears(rk, ck_s, mk_s, mac_key_s, ck_r, mk_r, mac_key_r, NULL);
        ECElement::finish();
    }

    void refresh_rchpk()
    {
        generate_random_scalar(*rchk);
        *rchpk = ECElement(*rchk);
    }

    // Π^ARatchet: two-step KDF + DistKGen
    void aratchet()
    {
        // Step 1: KDF(ARatchet, rk, server_rchpk, rchk) → (rk', ck_r)
        mpz_t dh_1_u, rk_prime, ck_r_new;
        mpz_inits(dh_1_u, rk_prime, ck_r_new, NULL);

        {
            auto dh = ECElement::montgomery_scalar_mul(server_rchpk->u, *rchk);
            coordinate2mpz(dh, dh_1_u);
        }

        hkdf_r(rk, dh_1_u, rk_prime, ck_r_new);
        mpz_set(ck_r, ck_r_new);

        // Step 2: Sample fresh rchk', DistKGen → rchpk'
        refresh_rchpk();

        // Step 3: KDF(ARatchet, rk', server_rchpk, rchk') → (rk'', ck_s)
        mpz_t dh_2_u, rk_new, ck_s_new;
        mpz_inits(dh_2_u, rk_new, ck_s_new, NULL);

        {
            auto dh = ECElement::montgomery_scalar_mul(server_rchpk->u, *rchk);
            coordinate2mpz(dh, dh_2_u);
        }

        hkdf_r(rk_prime, dh_2_u, rk_new, ck_s_new);
        mpz_set(rk, rk_new);
        mpz_set(ck_s, ck_s_new);

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[client aratchet] rk'", rk_prime, 64);
            print_mid_hex("[client aratchet] ck_r", ck_r, 64);
            print_mid_hex("[client aratchet] rk''", rk, 64);
            print_mid_hex("[client aratchet] ck_s", ck_s, 64);
        #endif

        mpz_clears(dh_1_u, rk_prime, ck_r_new, dh_2_u, rk_new, ck_s_new, NULL);
    }

    // Π^SRatchet (sender): hkdf_m(ck_s) → (ck_s', mk_s', mac_key_s')
    void sratchet_send()
    {
        mpz_t next_ck, next_mk, next_mac;
        mpz_inits(next_ck, next_mk, next_mac, NULL);
        hkdf_m(ck_s, next_ck, next_mk, next_mac);
        mpz_set(ck_s, next_ck);
        mpz_set(mk_s, next_mk);
        mpz_set(mac_key_s, next_mac);
        mpz_clears(next_ck, next_mk, next_mac, NULL);
    }

    // Π^SRatchet (receiver): hkdf_m(ck_r) → (ck_r', mk_r', mac_key_r')
    void sratchet_recv()
    {
        mpz_t next_ck, next_mk, next_mac;
        mpz_inits(next_ck, next_mk, next_mac, NULL);
        hkdf_m(ck_r, next_ck, next_mk, next_mac);
        mpz_set(ck_r, next_ck);
        mpz_set(mk_r, next_mk);
        mpz_set(mac_key_r, next_mac);
        mpz_clears(next_ck, next_mk, next_mac, NULL);
    }

    void send_hello()
    {
        {
            octetStream os;
            client_connection->receive_from(0, os);
            server_initial_public_keys->unpack(os);

            octetStream os2;
            initial_public_keys->pack(os2);
            client_connection->send_to_all_servers(os2);
        }

        // Verify server's prepk signature
        {
            Bytes server_prepk_msg = montgomery_public_key_bytes(server_initial_public_keys->prepk_mont);
            ECElement server_ipk_ed =
                server_initial_public_keys->ipk_mont.to_edwards(
                    server_initial_public_keys->prepk_sig.sign_bit());

            bool sig_ok = verify_ecdsa_local(
                server_initial_public_keys->prepk_sig,
                server_prepk_msg.data(),
                server_prepk_msg.size(),
                server_ipk_ed);

            if (!sig_ok)
                throw std::runtime_error("server prepk signature verification failed");

            std::cout << "[client recv: hello] server prepk signature verified" << std::endl;
        }

        {
            octetStream os;
            MontgomeryPoint::from_edwards(*epk).pack(os);
            MontgomeryPoint::from_edwards(*rchpk).pack(os);
            client_connection->send_to_all_servers(os);
        }

        mpz_t rk_0;
        mpz_init(rk_0);

        {
            mpz_t ms_1_x, ms_2_x, ms_3_x, ms_4_x, unused;
            mpz_inits(ms_1_x, ms_2_x, ms_3_x, ms_4_x, unused, NULL);

            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_initial_public_keys->prepk_mont.u, initial_keys->ik),
                ms_1_x);
            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_initial_public_keys->ipk_mont.u, *ek),
                ms_2_x);
            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_initial_public_keys->prepk_mont.u, *ek),
                ms_3_x);
            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_initial_public_keys->eprepks_mont[0].u, *ek),
                ms_4_x);

            #ifdef SIGNAL_DEBUG_MODE
                print_mid_hex("[client hello] ms_1", ms_1_x, 64);
                print_mid_hex("[client hello] ms_2", ms_2_x, 64);
                print_mid_hex("[client hello] ms_3", ms_3_x, 64);
                print_mid_hex("[client hello] ms_4", ms_4_x, 64);
            #endif

            hkdf_r_init_phase(ms_1_x, ms_2_x, ms_3_x, ms_4_x, rk_0, unused);

            mpz_clears(ms_1_x, ms_2_x, ms_3_x, ms_4_x, unused, NULL);
        }

        // ARatchet step 1: DH = prepk_s * rchk_c → (rk', ck_r)
        mpz_t rk_1, ck_r_val;
        mpz_inits(rk_1, ck_r_val, NULL);

        {
            mpz_t input_0_x;
            mpz_init(input_0_x);

            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_initial_public_keys->prepk_mont.u, *rchk),
                input_0_x);

            hkdf_r_init_phase_2(input_0_x, rk_0, rk_1, ck_r_val);

            mpz_clear(input_0_x);
        }

        // Receive refreshed rchpk' from server
        MontgomeryPoint server_rchpk_prime_mont;
        {
            octetStream os;
            client_connection->receive_from(0, os);
            server_rchpk_prime_mont.unpack(os);
        }

        // ARatchet step 2: DH = rchpk'_s * prek_c → (rk'', ck_s)
        mpz_t rk_2, ck_s_val;
        mpz_inits(rk_2, ck_s_val, NULL);

        {
            mpz_t input_1_x;
            mpz_init(input_1_x);

            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_rchpk_prime_mont.u, initial_keys->prek),
                input_1_x);

            hkdf_r_init_phase_2(input_1_x, rk_1, rk_2, ck_s_val);

            mpz_clear(input_1_x);
        }

        mpz_set(rk, rk_2);
        mpz_set(ck_s, ck_r_val);
        mpz_set(ck_r, ck_s_val);

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[client hello] final rk", rk, 64);
            print_mid_hex("[client hello] final ck_r", ck_r, 64);
            print_mid_hex("[client hello] final ck_s", ck_s, 64);
        #endif

        mpz_clears(rk_0, rk_1, ck_r_val, rk_2, ck_s_val, NULL);
    }

    void recv_hello()
    {
        {
            octetStream os;
            initial_public_keys->pack(os);
            client_connection->send_to_all_servers(os);

            octetStream os2;
            client_connection->receive_from(0, os2);
            server_initial_public_keys->unpack(os2);
        }

        // Verify server's prepk signature
        {
            Bytes server_prepk_msg = montgomery_public_key_bytes(server_initial_public_keys->prepk_mont);
            ECElement server_ipk_ed =
                server_initial_public_keys->ipk_mont.to_edwards(
                    server_initial_public_keys->prepk_sig.sign_bit());

            bool sig_ok = verify_ecdsa_local(
                server_initial_public_keys->prepk_sig,
                server_prepk_msg.data(),
                server_prepk_msg.size(),
                server_ipk_ed);

            if (!sig_ok)
                throw std::runtime_error("server prepk signature verification failed");

            std::cout << "[client recv: hello] server prepk signature verified" << std::endl;
        }

        {
            octetStream os;
            client_connection->receive_from(0, os);
            server_epk->unpack(os);
            server_rchpk->unpack(os);
        }

        mpz_t rk_0;
        mpz_init(rk_0);

        {
            mpz_t ms_1_x, ms_2_x, ms_3_x, ms_4_x, unused;
            mpz_inits(ms_1_x, ms_2_x, ms_3_x, ms_4_x, unused, NULL);

            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_initial_public_keys->ipk_mont.u, initial_keys->prek),
                ms_1_x);
            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_epk->u, initial_keys->ik),
                ms_2_x);
            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_epk->u, initial_keys->prek),
                ms_3_x);
            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_epk->u, initial_keys->epreks[0]),
                ms_4_x);

            #ifdef SIGNAL_DEBUG_MODE
                print_mid_hex("[client hello] ms_1", ms_1_x, 64);
                print_mid_hex("[client hello] ms_2", ms_2_x, 64);
                print_mid_hex("[client hello] ms_3", ms_3_x, 64);
                print_mid_hex("[client hello] ms_4", ms_4_x, 64);
            #endif

            hkdf_r_init_phase(ms_1_x, ms_2_x, ms_3_x, ms_4_x, rk_0, unused);

            mpz_clears(ms_1_x, ms_2_x, ms_3_x, ms_4_x, unused, NULL);
        }

        mpz_t rk_1, ck_0_0;
        mpz_inits(rk_1, ck_0_0, NULL);

        {
            mpz_t input_0_x;
            mpz_init(input_0_x);

            coordinate2mpz(
                ECElement::montgomery_scalar_mul(server_rchpk->u, initial_keys->prek),
                input_0_x);

            hkdf_r_init_phase_2(input_0_x, rk_0, rk_1, ck_0_0);

            mpz_clear(input_0_x);
        }

        mpz_set(rk, rk_1);
        mpz_set(ck_r, ck_0_0);
        sending_status = false;

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[client hello] final rk", rk, 64);
            print_mid_hex("[client hello] final ck_r", ck_r, 64);
        #endif

        mpz_clears(rk_0, rk_1, ck_0_0, NULL);
    }

    void send_message(const mpz_t& plaintext)
    {
        // Π^SRatchet(ck_s) as sender to obtain updated (ck_s, mk_s)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer symmetric_ratchet_timer;
        #endif

        sratchet_send();

        #ifdef SIGNAL_TIMER_MODE
            symmetric_ratchet_timer.stop_and_print("[client] symmetric ratchet update time");
        #endif

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer encryption_timer;
        #endif

        SignalMessage msg;
        msg.rchpk = MontgomeryPoint::from_edwards(*rchpk);

        ECElement::Coordinate tmp_nonce;
        generate_random_coordinate(tmp_nonce);
        coordinate2mpz(tmp_nonce, msg.nonce);
        mpz_mod_2exp(msg.nonce, msg.nonce, 128);

        // Encrypt(mk_s, pt, ad)
        encrypt_cbc_then_mac(
            mk_s,
            mac_key_s,
            msg.nonce,
            plaintext,
            16,
            msg.ciphertext,
            msg.mac);
        msg.ciphertext_size = 16;

        {
            octetStream os;
            msg.pack(os);
            client_connection->send_to_all_servers(os);
        }

        #ifdef SIGNAL_TIMER_MODE
            encryption_timer.stop_and_print("[client] message encryption time");
        #endif

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[client send] plaintext", plaintext, 32);
            print_mid_hex("[client send] rchpk", msg.rchpk.u, 64);
            print_mid_hex("[client send] nonce", msg.nonce, 32);
            print_mid_hex("[client send] ciphertext", msg.ciphertext, 32);
            print_mid_hex("[client send] mac", msg.mac, 16);
            print_mid_hex("[client send: symmetric ratchet] ck_s", ck_s, 64);
            print_mid_hex("[client send: symmetric ratchet] mk_s", mk_s, 64);
        #endif
    }

    void recv_message(mpz_t* plaintext_out = nullptr)
    {
        SignalMessage msg;
        {
            octetStream os;
            client_connection->receive_from(0, os);
            msg.unpack(os);
        }

        // Save checkpoint before processing
        mpz_t ck_r_cp, mk_r_cp, mac_key_r_cp, ck_s_cp, mk_s_cp, mac_key_s_cp, rk_cp;
        mpz_inits(ck_r_cp, mk_r_cp, mac_key_r_cp, ck_s_cp, mk_s_cp, mac_key_s_cp, rk_cp, NULL);
        mpz_set(ck_r_cp, ck_r); mpz_set(mk_r_cp, mk_r); mpz_set(mac_key_r_cp, mac_key_r);
        mpz_set(ck_s_cp, ck_s); mpz_set(mk_s_cp, mk_s); mpz_set(mac_key_s_cp, mac_key_s);
        mpz_set(rk_cp, rk);
        MontgomeryPoint server_rchpk_cp = *server_rchpk;
        bool sending_status_cp = sending_status;

        // If rchpk_c differs from stored, invoke Π^ARatchet
        if (msg.rchpk != *server_rchpk && sending_status == true)
        {
            #ifdef SIGNAL_TIMER_MODE
                SignalTimer asymmetric_ratchet_timer;
            #endif

            sending_status = false;
            *server_rchpk = msg.rchpk;
            aratchet();

            #ifdef SIGNAL_TIMER_MODE
                asymmetric_ratchet_timer.stop_and_print("[client] asymmetric ratchet update time");
            #endif
        }

        // Π^SRatchet(ck_r) as receiver to obtain updated (ck_r, mk_r)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer symmetric_ratchet_timer;
        #endif

        sratchet_recv();

        #ifdef SIGNAL_TIMER_MODE
            symmetric_ratchet_timer.stop_and_print("[client] symmetric ratchet update time");
        #endif

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer decryption_timer;
        #endif

        // Decrypt(mk_r, ct, ad)
        mpz_t plaintext_mpz, recomputed_mac_mpz;
        mpz_inits(plaintext_mpz, recomputed_mac_mpz, NULL);

        decrypt_cbc_then_mac(
            mk_r,
            mac_key_r,
            msg.nonce,
            msg.ciphertext,
            msg.ciphertext_size,
            plaintext_mpz,
            recomputed_mac_mpz);

        mpz_mod_2exp(recomputed_mac_mpz, recomputed_mac_mpz, 64);

        if (mpz_cmp(recomputed_mac_mpz, msg.mac) != 0) {
            // Restore checkpoint on failure
            mpz_set(ck_r, ck_r_cp); mpz_set(mk_r, mk_r_cp); mpz_set(mac_key_r, mac_key_r_cp);
            mpz_set(ck_s, ck_s_cp); mpz_set(mk_s, mk_s_cp); mpz_set(mac_key_s, mac_key_s_cp);
            mpz_set(rk, rk_cp);
            *server_rchpk = server_rchpk_cp;
            sending_status = sending_status_cp;
            mpz_clears(ck_r_cp, mk_r_cp, mac_key_r_cp, ck_s_cp, mk_s_cp, mac_key_s_cp, rk_cp, NULL);
            mpz_clears(plaintext_mpz, recomputed_mac_mpz, NULL);
            throw std::runtime_error("client message MAC verification failed, state restored");
        }

        #ifdef SIGNAL_TIMER_MODE
            decryption_timer.stop_and_print("[client] message decryption time");
        #endif

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[client recv] nonce", msg.nonce, 32);
            print_mid_hex("[client recv] ciphertext", msg.ciphertext, 32);
            print_mid_hex("[client recv] mac recv", msg.mac, 16);
            print_mid_hex("[client recv] mac recomputed", recomputed_mac_mpz, 16);
            print_mid_hex("[client recv] plaintext", plaintext_mpz, 32);
            print_mid_hex("[client recv: symmetric ratchet] ck_r", ck_r, 64);
            print_mid_hex("[client recv: symmetric ratchet] mk_r", mk_r, 64);
        #endif

        if (plaintext_out)
            mpz_set(*plaintext_out, plaintext_mpz);

        mpz_clears(ck_r_cp, mk_r_cp, mac_key_r_cp, ck_s_cp, mk_s_cp, mac_key_s_cp, rk_cp, NULL);
        mpz_clears(plaintext_mpz, recomputed_mac_mpz, NULL);
    }
};

#endif
