#ifndef SIGNAL_SERVER_HPP
#define SIGNAL_SERVER_HPP

#include "signal_server_base.hpp"
#include "signal_external_client.hpp"
#include "signal_ag2pc_primitives.hpp"

class SignalServer : public SignalServerBase
{
private:
    std::unique_ptr<SignalEmpHkdf> emp_hkdf;
    std::unique_ptr<SignalEmpAES> emp_aes;

    mpz_t p_modulus; 

    void open_emp_xor_share(mpz_t& local_share, mpz_t& opened)
    {
        octetStream os;
        octetStream os_other;
        mpz_t other_share;
        mpz_init(other_share);

        pack_mpz(local_share, os);

        if (my_num() == 0)
        {
            send_to(1, os);
            receive_from(1, os_other);
        }
        else
        {
            receive_from(0, os_other);
            send_to(0, os);
        }

        unpack_mpz(other_share, os_other);
        mpz_xor(opened, local_share, other_share);
        mpz_clear(other_share);
    }

    void open_add_share(mpz_t& local_share, mpz_t& opened, mpz_t modulus = 0)
    {
        octetStream os;
        octetStream os_other;
        mpz_t other_share;
        mpz_init(other_share);

        pack_mpz(local_share, os);

        if (my_num() == 0)
        {
            send_to(1, os);
            receive_from(1, os_other);
        }
        else
        {
            receive_from(0, os_other);
            send_to(0, os);
        }

        unpack_mpz(other_share, os_other);
        mpz_add(opened, local_share, other_share);
        if (modulus != 0)
            mpz_mod(opened, opened, modulus);
        mpz_clear(other_share);
    }

    void open_add_share_with_commitment(mpz_t& local_share, mpz_t& opened, mpz_t modulus = 0)
    {
        octetStream os_commit_local, os_commit_other;
        octetStream os_share_local, os_share_other;

        mpz_t local_commitment, other_commitment, recomputed_other_commitment;
        mpz_t other_share;
        mpz_inits(local_commitment, other_commitment, recomputed_other_commitment, other_share, NULL);

        // 1) 本地先算 commitment
        compute_mpz_commitment(local_share, local_commitment);
        pack_mpz(local_commitment, os_commit_local);

        // 2) 先交换 commitment
        if (my_num() == 0)
        {
            send_to(1, os_commit_local);
            receive_from(1, os_commit_other);
        }
        else
        {
            receive_from(0, os_commit_other);
            send_to(0, os_commit_local);
        }

        unpack_mpz(other_commitment, os_commit_other);

        // 3) 再交换真实 share
        pack_mpz(local_share, os_share_local);

        if (my_num() == 0)
        {
            send_to(1, os_share_local);
            receive_from(1, os_share_other);
        }
        else
        {
            receive_from(0, os_share_other);
            send_to(0, os_share_local);
        }

        unpack_mpz(other_share, os_share_other);

        // 4) 验证对方 share 是否匹配之前承诺的 commitment
        compute_mpz_commitment(other_share, recomputed_other_commitment);

        if (mpz_cmp(other_commitment, recomputed_other_commitment) != 0)
            throw std::runtime_error("nonce share commitment verification failed");

        // 5) 验证通过后再 open
        mpz_add(opened, local_share, other_share);
        if (modulus != 0)
            mpz_mod(opened, opened, modulus);

        mpz_clears(local_commitment, other_commitment, recomputed_other_commitment, other_share, NULL);
    }

    // Authenticated ECtF API. The returned cpShare contains both the local
    // value share and the SPDZ MAC share.
    cpShare run_ectf_authenticated(ECElement& input)
    {
        return ectf->run_edwards_x(input.x(), input.y());
    }

    cpShare run_ectf_montgomery_authenticated(ECElement& input)
    {
        return ectf->run_montgomery_u(input.x(), input.y());
    }

    // Compatibility wrappers for the current EMP interface.
    //
    // WARNING: these wrappers discard the SPDZ MAC and only export the local
    // additive value share. ECtF itself remains actively secure, but the
    // ECtF -> EMP boundary is NOT maliciously secure. Replace these wrappers
    // with a proven authenticated arithmetic-to-Boolean mixing protocol for
    // end-to-end malicious security.
    void run_ectf(ECElement& input, mpz_t& x_share)
    {
        cpShare authenticated = run_ectf_authenticated(input);
        ectf->export_local_value_share(authenticated, x_share);
    }

    void run_ectf_montgomery(
        ECElement& input,
        mpz_t& u_share)
    {
        cpShare authenticated =
            run_ectf_montgomery_authenticated(input);
        ectf->export_local_value_share(authenticated, u_share);
    }

public:
    SignalExternalClient client_connection;
    ECElement client_epk, client_rchpk;
    MontgomeryPoint client_rchpk_mont;
    ECElement::Scalar rchk_share;
    ECElement rchpk;
    mpz_t rk;
    mpz_t ck_s, mk_s, mac_key_s;   // sending chain
    mpz_t ck_r, mk_r, mac_key_r;   // receiving chain
    bool sending_status = false;
    bool is_setup = false;

    // Machine-readable online sub-phase durations consumed by the unified
    // timing report of the calling program.
    double setup_sender_seconds = 0;   // Pi^SetupSender
    double sratchet_seconds = 0;       // Pi^SRatchet of the last send
    double setup_encrypt_seconds = 0;  // Encrypt of the last send

    SignalServer(int argc,
                 const char** argv,
                 int _player_id,
                 std::size_t symmetric_ratchet_preprocess_count = 1)
    : SignalServerBase(argc, argv, _player_id), client_connection(_player_id, SIGNAL_EXTERNAL_CLIENT_BASE_PORT)
    {
        mpz_inits(rk, ck_s, mk_s, mac_key_s, ck_r, mk_r, mac_key_r, NULL);

        emp_hkdf = std::make_unique<SignalEmpHkdf>(player_id, SIGNAL_EMP_HKDF_PORT);
        emp_aes = std::make_unique<SignalEmpAES>(player_id, SIGNAL_EMP_AES_PORT);

        preprocess_symmetric_ratchets(
            symmetric_ratchet_preprocess_count);
        refresh_rchpk();

        mpz_init(p_modulus);
        mpz_set(p_modulus, ectf->modulus());
    }

    ~SignalServer()
    {
        mpz_clears(rk, ck_s, mk_s, mac_key_s, ck_r, mk_r, mac_key_r, p_modulus, NULL);
    }

    void preprocess_symmetric_ratchets(std::size_t count = 1)
    {
        if (count == 0)
        {
            return;
        }

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer preprocess_timer;
        #endif

        emp_hkdf->preprocess_hkdf_m(count);

        #ifdef SIGNAL_TIMER_MODE
            preprocess_timer.stop_and_print(
                "[server offline] symmetric ratchet preprocessing");
        #endif
    }

    void refresh_rchpk()
    {
        generate_random_scalar(rchk_share);
        ECElement rchpk_share = ECElement(rchk_share);
        {
            octetStream os;
            octetStream os_other;
            ECElement other_share;
            rchpk_share.pack(os);
            if (player_id == 0)
            {
                send_to(1, os);
                receive_from(1, os_other);
            }
            else
            {
                receive_from(0, os_other);
                send_to(0, os);
            }
            other_share.unpack(os_other);
            rchpk = rchpk_share + other_share;
        }
    }

    // Π^SRatchet (sending chain): [ck_s] → ([ck'_s], [mk'_s])
    void sratchet_send()
    {
        mpz_t next_ck, next_mk, next_mac;
        mpz_inits(next_ck, next_mk, next_mac, NULL);
        emp_hkdf->hkdf_m_local(ck_s, next_ck, next_mk, next_mac);
        mpz_set(ck_s, next_ck);
        mpz_set(mk_s, next_mk);
        mpz_set(mac_key_s, next_mac);
        mpz_clears(next_ck, next_mk, next_mac, NULL);
    }

    // Π^SRatchet (receiving chain): [ck_r] → ([ck'_r], [mk'_r])
    void sratchet_recv()
    {
        mpz_t next_ck, next_mk, next_mac;
        mpz_inits(next_ck, next_mk, next_mac, NULL);
        emp_hkdf->hkdf_m_local(ck_r, next_ck, next_mk, next_mac);
        mpz_set(ck_r, next_ck);
        mpz_set(mk_r, next_mk);
        mpz_set(mac_key_r, next_mac);
        mpz_clears(next_ck, next_mk, next_mac, NULL);
    }

    // Π^ARatchet: ([rk], [rchk], rchpk_c) → ([rk''], [ck_r], [ck_s], rchpk', [rchk'])
    void aratchet(const ECElement& peer_rchpk)
    {
        // ECTF: rchk_share * peer_rchpk → u-coordinate share
        // Both KDF steps use the same DH result, so compute once.
        ECElement dh_point = rchk_share * peer_rchpk;
        mpz_t dh_x;
        mpz_init(dh_x);
        run_ectf_montgomery(dh_point, dh_x);

        // Two sequential HKDF-R in a single EMP session:
        // Step 1: KDF([rk], dh_x) → ([rk'], [ck_r])
        // Step 2: KDF([rk'], dh_x) → ([rk''], [ck_s])
        mpz_t rk_prime, ck_r_new, rk_new, ck_s_new;
        mpz_inits(rk_prime, ck_r_new, rk_new, ck_s_new, NULL);
        emp_hkdf->hkdf_r_local_double(
            rk, dh_x, rk_prime, ck_r_new, rk_new, ck_s_new);

        mpz_set(ck_r, ck_r_new);
        mpz_set(rk, rk_new);
        mpz_set(ck_s, ck_s_new);

        // Sample fresh [rchk'], DistKGen → rchpk'
        refresh_rchpk();

        mpz_clears(dh_x, rk_prime, ck_r_new, rk_new, ck_s_new, NULL);
    }

    void recv_hello()
    {
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer recv_hello_timer;
        #endif

        Player& p = player();

        if (p.my_num() == 0)
        {
            octetStream os;
            initial_public_keys->pack(os);
            client_connection.send_to_client(os);
        }

        {
            octetStream os2;
            client_connection.receive_from_client(os2);
            client_initial_public_keys->unpack(os2);

            octetStream os3;
            client_connection.receive_from_client(os3);
            MontgomeryPoint client_epk_mont;
            client_epk_mont.unpack(os3);
            client_rchpk_mont.unpack(os3);
            client_epk = client_epk_mont.to_edwards(false);
            client_rchpk = client_rchpk_mont.to_edwards(false);
        }

        ECElement client_ipk_ed;
        {
            Bytes client_prepk_msg = montgomery_public_key_bytes(client_initial_public_keys->prepk_mont);
            client_ipk_ed =
                client_initial_public_keys->ipk_mont.to_edwards(
                    client_initial_public_keys->prepk_sig.sign_bit());

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer verify_sig_timer;
            #endif

            bool sig_ok = verify_ecdsa_local(
                client_initial_public_keys->prepk_sig,
                client_prepk_msg.data(),
                client_prepk_msg.size(),
                client_ipk_ed);

            #ifdef SIGNAL_TIMER_MODE
                verify_sig_timer.stop_and_print("[server recv: hello] client prepk signature verification");
            #endif

            if (!sig_ok)
                throw std::runtime_error("client prepk signature verification failed");

            std::cout << "[server recv: hello] client prepk signature verified" << std::endl;
        }

        mpz_t x_input_local_shares[5];
        for (int i = 0; i < 5; ++i)
            mpz_init(x_input_local_shares[i]);

        {
            ECElement ms_1 = initial_keys->prek.get_share() * client_ipk_ed;
            ECElement ms_2 = initial_keys->ik.get_share() * client_epk;
            ECElement ms_3 = initial_keys->prek.get_share() * client_epk;
            ECElement ms_4 = initial_keys->epreks[0].get_share() * client_epk;
            ECElement ratchet_dh =
                initial_keys->prek.get_share() * client_rchpk;
            run_ectf_montgomery(ms_1, x_input_local_shares[0]);
            run_ectf_montgomery(ms_2, x_input_local_shares[1]);
            run_ectf_montgomery(ms_3, x_input_local_shares[2]);
            run_ectf_montgomery(ms_4, x_input_local_shares[3]);
            run_ectf_montgomery(ratchet_dh, x_input_local_shares[4]);
        }

        mpz_t rk_1, ck_0_0;
        mpz_inits(rk_1, ck_0_0, NULL);
        emp_hkdf->hkdf_r_init_combined_local(
            x_input_local_shares[0],
            x_input_local_shares[1],
            x_input_local_shares[2],
            x_input_local_shares[3],
            x_input_local_shares[4],
            rk_1,
            ck_0_0);

        mpz_set(rk, rk_1);
        mpz_set(ck_r, ck_0_0);
        mpz_set(ck_s, ck_0_0);

        #ifdef SIGNAL_TIMER_MODE
            recv_hello_timer.stop_and_print("[server recv hello] hello");
        #endif

        #ifdef SIGNAL_DEBUG_MODE
            {
                mpz_t opened_rk, opened_ck;
                mpz_inits(opened_rk, opened_ck, NULL);

                open_emp_xor_share(rk, opened_rk);
                open_emp_xor_share(ck_r, opened_ck);

                print_mid_hex("final rk opened", opened_rk, 64);
                print_mid_hex("final ck_r opened", opened_ck, 64);

                mpz_clears(opened_rk, opened_ck, NULL);
            }
        #endif

        for (int i = 0; i < 5; ++i)
            mpz_clear(x_input_local_shares[i]);

        mpz_clears(rk_1, ck_0_0, NULL);
    }

    void send_hello()
    {
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer send_hello_timer;
        #endif

        {
            octetStream os;
            client_connection.receive_from_client(os);
            client_initial_public_keys->unpack(os);
        }

        ECElement client_ipk_ed;
        ECElement client_prepk_ed;
        ECElement client_eprepk_ed;
        {
            Bytes client_prepk_msg = montgomery_public_key_bytes(client_initial_public_keys->prepk_mont);
            client_ipk_ed =
                client_initial_public_keys->ipk_mont.to_edwards(
                    client_initial_public_keys->prepk_sig.sign_bit());

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer verify_sig_timer;
            #endif

            bool sig_ok = verify_ecdsa_local(
                client_initial_public_keys->prepk_sig,
                client_prepk_msg.data(),
                client_prepk_msg.size(),
                client_ipk_ed);

            #ifdef SIGNAL_TIMER_MODE
                verify_sig_timer.stop_and_print("[server send: hello] client prepk signature verification");
            #endif

            if (!sig_ok)
                throw std::runtime_error("client prepk signature verification failed");

            std::cout << "[server send: hello] client prepk signature verified" << std::endl;

            client_prepk_ed = client_initial_public_keys->prepk_mont.to_edwards(false);
            if (client_initial_public_keys->eprepks_mont.empty())
                throw std::runtime_error("client one-time prekey is missing");
            client_eprepk_ed = client_initial_public_keys->eprepks_mont[0].to_edwards(false);
        }

        pShare epk_share = generate_random_pshare();
        ECElement epk;
        {
            cShare _epk(epk_share);
            typename cShare::Direct_MC MCc(mc->get_alphai());
            vector<ECElement> opened;
            vector<cShare> to_open;
            to_open.push_back(_epk);

            MCc.POpen(opened, to_open, *P);
            MCc.Check(*P);
            epk = opened[0];
        }

        refresh_rchpk();

        if (my_num() == 0)
        {
            octetStream os;
            initial_public_keys->pack(os);
            client_connection.send_to_client(os);

            octetStream os2;
            MontgomeryPoint epk_mont = MontgomeryPoint::from_edwards(epk);
            MontgomeryPoint rchpk_mont = MontgomeryPoint::from_edwards(rchpk);
            epk_mont.pack(os2);
            rchpk_mont.pack(os2);
            client_connection.send_to_client(os2);
        }

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer asym_timer;
        #endif

        mpz_t x_input_local_shares[5];
        for (int i = 0; i < 5; ++i)
            mpz_init(x_input_local_shares[i]);

        {
            ECElement ms_1 = initial_keys->ik.get_share() * client_prepk_ed;
            ECElement ms_2 = epk_share.get_share() * client_ipk_ed;
            ECElement ms_3 = epk_share.get_share() * client_prepk_ed;
            ECElement ms_4 = epk_share.get_share() * client_eprepk_ed;
            ECElement ratchet_dh = rchk_share * client_prepk_ed;
            run_ectf_montgomery(ms_1, x_input_local_shares[0]);
            run_ectf_montgomery(ms_2, x_input_local_shares[1]);
            run_ectf_montgomery(ms_3, x_input_local_shares[2]);
            run_ectf_montgomery(ms_4, x_input_local_shares[3]);
            run_ectf_montgomery(ratchet_dh, x_input_local_shares[4]);
        }

        mpz_t rk_1, ck_0_0;
        mpz_inits(rk_1, ck_0_0, NULL);
        emp_hkdf->hkdf_r_init_combined_local(
            x_input_local_shares[0],
            x_input_local_shares[1],
            x_input_local_shares[2],
            x_input_local_shares[3],
            x_input_local_shares[4],
            rk_1,
            ck_0_0);

        mpz_t ck_0_1, mk_0_0, mac_key_0_0;
        mpz_inits(ck_0_1, mk_0_0, mac_key_0_0, NULL);

        emp_hkdf->hkdf_m_local(ck_0_0, ck_0_1, mk_0_0, mac_key_0_0);

        mpz_set(rk, rk_1);
        mpz_set(ck_s, ck_0_1);
        mpz_set(mk_s, mk_0_0);
        mpz_set(mac_key_s, mac_key_0_0);

        sending_status = true;

        #ifdef SIGNAL_TIMER_MODE
            asym_timer.stop_and_print("[server send hello] asymmetric key update");
            send_hello_timer.stop_and_print("[server send hello] hello");
        #endif

        #ifdef SIGNAL_DEBUG_MODE
            {
                mpz_t opened_rk, opened_ck, opened_mk;
                mpz_inits(opened_rk, opened_ck, opened_mk, NULL);

                open_emp_xor_share(rk, opened_rk);
                open_emp_xor_share(ck_s, opened_ck);
                open_emp_xor_share(mk_s, opened_mk);

                print_mid_hex("final rk opened", opened_rk, 64);
                print_mid_hex("final ck_s opened", opened_ck, 64);
                print_mid_hex("final mk_s opened", opened_mk, 64);

                mpz_clears(opened_rk, opened_ck, opened_mk, NULL);
            }
        #endif

        for (int i = 0; i < 5; ++i)
            mpz_clear(x_input_local_shares[i]);

        mpz_clears(
            rk_1,
            ck_0_0,
            ck_0_1,
            mk_0_0,
            mac_key_0_0,
            NULL);
    }

    void setup_sender()
    {
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer setup_sender_timer;
        #endif

        {
            octetStream os;
            client_connection.receive_from_client(os);
            client_initial_public_keys->unpack(os);
        }

        ECElement client_ipk_ed;
        ECElement client_prepk_ed;
        ECElement client_eprepk_ed;
        {
            Bytes client_prepk_msg = montgomery_public_key_bytes(client_initial_public_keys->prepk_mont);
            client_ipk_ed =
                client_initial_public_keys->ipk_mont.to_edwards(
                    client_initial_public_keys->prepk_sig.sign_bit());

            #ifdef SIGNAL_TIMER_MODE
                SignalTimer verify_sig_timer;
            #endif

            bool sig_ok = verify_ecdsa_local(
                client_initial_public_keys->prepk_sig,
                client_prepk_msg.data(),
                client_prepk_msg.size(),
                client_ipk_ed);

            #ifdef SIGNAL_TIMER_MODE
                verify_sig_timer.stop_and_print("[setup sender] client prepk signature verification");
            #endif

            if (!sig_ok)
                throw std::runtime_error("client prepk signature verification failed");

            std::cout << "[setup sender] client prepk signature verified" << std::endl;

            client_prepk_ed = client_initial_public_keys->prepk_mont.to_edwards(false);
            if (client_initial_public_keys->eprepks_mont.empty())
                throw std::runtime_error("client one-time prekey is missing");
            client_eprepk_ed = client_initial_public_keys->eprepks_mont[0].to_edwards(false);
        }

        pShare epk_share = generate_random_pshare();
        ECElement epk;
        {
            cShare _epk(epk_share);
            typename cShare::Direct_MC MCc(mc->get_alphai());
            vector<ECElement> opened;
            vector<cShare> to_open;
            to_open.push_back(_epk);

            MCc.POpen(opened, to_open, *P);
            MCc.Check(*P);
            epk = opened[0];
        }

        refresh_rchpk();

        if (my_num() == 0)
        {
            octetStream os;
            initial_public_keys->pack(os);
            client_connection.send_to_client(os);

            octetStream os2;
            MontgomeryPoint epk_mont = MontgomeryPoint::from_edwards(epk);
            MontgomeryPoint rchpk_mont = MontgomeryPoint::from_edwards(rchpk);
            epk_mont.pack(os2);
            rchpk_mont.pack(os2);
            client_connection.send_to_client(os2);
        }

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer asym_timer;
        #endif

        mpz_t x_input_local_shares[5];
        for (int i = 0; i < 5; ++i)
            mpz_init(x_input_local_shares[i]);

        {
            ECElement ms_1 = initial_keys->ik.get_share() * client_prepk_ed;
            ECElement ms_2 = epk_share.get_share() * client_ipk_ed;
            ECElement ms_3 = epk_share.get_share() * client_prepk_ed;
            ECElement ms_4 = epk_share.get_share() * client_eprepk_ed;
            ECElement ratchet_dh = rchk_share * client_prepk_ed;
            run_ectf_montgomery(ms_1, x_input_local_shares[0]);
            run_ectf_montgomery(ms_2, x_input_local_shares[1]);
            run_ectf_montgomery(ms_3, x_input_local_shares[2]);
            run_ectf_montgomery(ms_4, x_input_local_shares[3]);
            run_ectf_montgomery(ratchet_dh, x_input_local_shares[4]);
        }

        mpz_t rk_1, ck_0_0;
        mpz_inits(rk_1, ck_0_0, NULL);
        emp_hkdf->hkdf_r_init_combined_local(
            x_input_local_shares[0],
            x_input_local_shares[1],
            x_input_local_shares[2],
            x_input_local_shares[3],
            x_input_local_shares[4],
            rk_1,
            ck_0_0);

        #ifdef SIGNAL_TIMER_MODE
            asym_timer.stop_and_print("[setup sender] asymmetric key update");
        #endif

        mpz_set(rk, rk_1);
        mpz_set(ck_s, ck_0_0);

        is_setup = true;
        sending_status = true;

        #ifdef SIGNAL_TIMER_MODE
            setup_sender_timer.stop_and_print("[setup sender] total");
            setup_sender_seconds = setup_sender_timer.elapsed_seconds();
        #endif

        for (int i = 0; i < 5; ++i)
            mpz_clear(x_input_local_shares[i]);

        mpz_clears(rk_1, ck_0_0, NULL);
    }

    // Π^SetupReceiver
    void setup_receiver()
    {
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer setup_receiver_timer;
        #endif

        Player& p = player();

        // Send server initial public keys to client (matches client send_hello's receive_from(0))
        if (p.my_num() == 0)
        {
            octetStream os;
            initial_public_keys->pack(os);
            client_connection.send_to_client(os);
        }

        // Receive client public keys: ipk_c, prepk_c, eprepk_c, epk_c, rchpk_c
        ECElement client_ipk_ed;
        ECElement client_epk_ed;
        {
            octetStream os;
            client_connection.receive_from_client(os);
            client_initial_public_keys->unpack(os);

            octetStream os2;
            client_connection.receive_from_client(os2);
            MontgomeryPoint client_epk_mont;
            client_epk_mont.unpack(os2);
            client_rchpk_mont.unpack(os2);
            client_epk_ed = client_epk_mont.to_edwards(false);
            client_rchpk = client_rchpk_mont.to_edwards(false);

            client_ipk_ed = client_initial_public_keys->ipk_mont.to_edwards(false);
        }

        // X3DH KDF (matches client send_hello order):
        // ms_1 = prek_s * ipk_c, ms_2 = ik_s * epk_c, ms_3 = prek_s * epk_c, ms_4 = epreks_s * epk_c
        mpz_t x_input_local_shares[5];
        for (int i = 0; i < 5; ++i)
            mpz_init(x_input_local_shares[i]);

        {
            ECElement ms_1 = initial_keys->prek.get_share() * client_ipk_ed;
            ECElement ms_2 = initial_keys->ik.get_share() * client_epk_ed;
            ECElement ms_3 = initial_keys->prek.get_share() * client_epk_ed;
            ECElement ms_4 = initial_keys->epreks[0].get_share() * client_epk_ed;
            ECElement dh_1 =
                initial_keys->prek.get_share() * client_rchpk;
            run_ectf_montgomery(ms_1, x_input_local_shares[0]);
            run_ectf_montgomery(ms_2, x_input_local_shares[1]);
            run_ectf_montgomery(ms_3, x_input_local_shares[2]);
            run_ectf_montgomery(ms_4, x_input_local_shares[3]);
            run_ectf_montgomery(dh_1, x_input_local_shares[4]);
        }

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer asym_timer;
        #endif

        // ARatchet step 1: KDF(ARatchet, [rk], rchpk_c, [prek]) → ([rk'], [ck_r])
        mpz_t rk_1, ck_r_val;
        mpz_inits(rk_1, ck_r_val, NULL);
        emp_hkdf->hkdf_r_init_combined_local(
            x_input_local_shares[0],
            x_input_local_shares[1],
            x_input_local_shares[2],
            x_input_local_shares[3],
            x_input_local_shares[4],
            rk_1,
            ck_r_val);

        // DistKGen: sample fresh [rchk'] and obtain rchpk'
        refresh_rchpk();

        // Send refreshed rchpk' to client (needed for client's ARatchet step 2)
        if (p.my_num() == 0)
        {
            octetStream os;
            MontgomeryPoint rchpk_mont = MontgomeryPoint::from_edwards(rchpk);
            rchpk_mont.pack(os);
            client_connection.send_to_client(os);
        }

        // ARatchet step 2: KDF(ARatchet, [rk'], rchpk_c, [rchk']) → ([rk''], [ck_s])
        mpz_t rk_2, ck_s_val;
        mpz_inits(rk_2, ck_s_val, NULL);

        {
            ECElement dh_2 = rchk_share * client_rchpk;
            mpz_t dh_2_x;
            mpz_init(dh_2_x);
            run_ectf_montgomery(dh_2, dh_2_x);

            emp_hkdf->hkdf_r_init_phase_2_local(dh_2_x, rk_1, rk_2, ck_s_val);
            mpz_clear(dh_2_x);
        }

        #ifdef SIGNAL_TIMER_MODE
            asym_timer.stop_and_print("[setup receiver] asymmetric key setup");
        #endif

        is_setup = true;
        mpz_set(rk, rk_2);
        mpz_set(ck_r, ck_r_val);
        mpz_set(ck_s, ck_s_val);

        #ifdef SIGNAL_TIMER_MODE
            setup_receiver_timer.stop_and_print("[setup receiver] total");
        #endif

        for (int i = 0; i < 5; ++i)
            mpz_clear(x_input_local_shares[i]);

        mpz_clears(rk_1, ck_r_val, rk_2, ck_s_val, NULL);
    }

    void recv_message()
    {
        SignalMessage msg;
        {
            octetStream os;
            client_connection.receive_from_client(os);
            msg.unpack(os);
        }

        // Save checkpoint before processing
        mpz_t ck_r_cp, mk_r_cp, mac_key_r_cp, ck_s_cp, mk_s_cp, mac_key_s_cp, rk_cp;
        mpz_inits(ck_r_cp, mk_r_cp, mac_key_r_cp, ck_s_cp, mk_s_cp, mac_key_s_cp, rk_cp, NULL);
        mpz_set(ck_r_cp, ck_r);
        mpz_set(mk_r_cp, mk_r);
        mpz_set(mac_key_r_cp, mac_key_r);
        mpz_set(ck_s_cp, ck_s);
        mpz_set(mk_s_cp, mk_s);
        mpz_set(mac_key_s_cp, mac_key_s);
        mpz_set(rk_cp, rk);
        ECElement rchpk_cp = rchpk;
        ECElement client_rchpk_cp = client_rchpk;
        MontgomeryPoint client_rchpk_mont_cp = client_rchpk_mont;
        bool sending_status_cp = sending_status;

        // If rchpk_c differs from stored, invoke ARatchet
        if (msg.rchpk != client_rchpk_mont && sending_status == true)
        {
            #ifdef SIGNAL_TIMER_MODE
                SignalTimer asym_timer;
            #endif

            sending_status = false;
            client_rchpk_mont = msg.rchpk;
            client_rchpk = msg.rchpk.to_edwards(false);
            aratchet(client_rchpk);

            #ifdef SIGNAL_TIMER_MODE
                asym_timer.stop_and_print("[server recv] asymmetric key refresh");
            #endif
        }

        // SRatchet(ck_r) as receiver BEFORE decrypt to obtain mk_r
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer sym_timer;
        #endif

        sratchet_recv();

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[server recv: symmetric ratchet] next ck_r", ck_r, 64);
            print_mid_hex("[server recv: symmetric ratchet] next mk_r", mk_r, 64);
        #endif

        #ifdef SIGNAL_TIMER_MODE
            sym_timer.stop_and_print("[server recv] symmetric key ratchet");
        #endif

        // Decrypt(mk_r, ct, ad)
        mpz_t recomputed_mac_mpz, plaintext_mpz;
        mpz_inits(recomputed_mac_mpz, plaintext_mpz, NULL);

        #ifdef SIGNAL_TIMER_MODE
            SignalTimer decrypt_timer;
        #endif

        bool mac_valid = emp_aes->decrypt_cbc_then_mac_public(
            mk_r,
            mac_key_r,
            msg.nonce,
            msg.ciphertext,
            msg.ciphertext_size * 8,
            msg.mac,
            plaintext_mpz,
            recomputed_mac_mpz
        );

        #ifdef SIGNAL_TIMER_MODE
            decrypt_timer.stop_and_print("[server recv] decrypt");
        #endif

        mpz_mod_2exp(recomputed_mac_mpz, recomputed_mac_mpz, 64);

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[server recv] nonce", msg.nonce, 32);
            print_mid_hex("[server recv] ciphertext", msg.ciphertext, 32);
            print_mid_hex("[server recv] mac recv", msg.mac, 16);
            print_mid_hex("[server recv] mac recomputed", recomputed_mac_mpz, 16);
            print_mid_hex("[server recv] plaintext", plaintext_mpz, 32);
        #endif

        if (!mac_valid || mpz_cmp(recomputed_mac_mpz, msg.mac) != 0) {
            // Restore checkpoint on failure
            mpz_set(ck_r, ck_r_cp);
            mpz_set(mk_r, mk_r_cp);
            mpz_set(mac_key_r, mac_key_r_cp);
            mpz_set(ck_s, ck_s_cp);
            mpz_set(mk_s, mk_s_cp);
            mpz_set(mac_key_s, mac_key_s_cp);
            mpz_set(rk, rk_cp);
            rchpk = rchpk_cp;
            client_rchpk = client_rchpk_cp;
            client_rchpk_mont = client_rchpk_mont_cp;
            sending_status = sending_status_cp;
            mpz_clears(ck_r_cp, mk_r_cp, mac_key_r_cp, ck_s_cp, mk_s_cp, mac_key_s_cp, rk_cp, NULL);
            mpz_clears(recomputed_mac_mpz, plaintext_mpz, NULL);
            throw std::runtime_error("message MAC verification failed, state restored");
        }

        mpz_clears(ck_r_cp, mk_r_cp, mac_key_r_cp, ck_s_cp, mk_s_cp, mac_key_s_cp, rk_cp, NULL);
        mpz_clears(recomputed_mac_mpz, plaintext_mpz, NULL);
    }

    void send_message(mpz_t plaintext)
    {
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer send_timer;
        #endif

        // SRatchet(ck_s) as sender to obtain updated (ck_s, mk_s)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer sym_timer;
        #endif

        sratchet_send();

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[server send: symmetric ratchet] next ck_s", ck_s, 64);
            print_mid_hex("[server send: symmetric ratchet] next mk_s", mk_s, 64);
        #endif

        #ifdef SIGNAL_TIMER_MODE
            sym_timer.stop_and_print("[server send] symmetric key ratchet");
        #endif

        SignalMessage msg;
        msg.rchpk = MontgomeryPoint::from_edwards(rchpk);

        {
            ECElement::Coordinate nonce_share;
            mpz_t nonce_local_share;
            mpz_init(nonce_local_share);

            generate_random_coordinate(nonce_share);
            coordinate2mpz(nonce_share, nonce_local_share);

            // open with commitment
            open_add_share_with_commitment(nonce_local_share, msg.nonce, p_modulus);

            mpz_mod_2exp(msg.nonce, msg.nonce, 128);
            mpz_clear(nonce_local_share);
        }

        // Encrypt(mk_s, pt, ad)
        {
            #ifdef SIGNAL_TIMER_MODE
                SignalTimer encrypt_timer;
            #endif

            emp_aes->encrypt_cbc_then_mac_public(
                mk_s,
                mac_key_s,
                msg.nonce,
                plaintext,
                msg.ciphertext,
                msg.mac
            );
            msg.ciphertext_size = 16;

            #ifdef SIGNAL_TIMER_MODE
                encrypt_timer.stop_and_print("[server send] encrypt");
            #endif
        }

        {
            octetStream os;
            msg.pack(os);
            client_connection.send_to_client(os);
        }

        #ifdef SIGNAL_TIMER_MODE
            send_timer.stop_and_print("[server send] total");
        #endif

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[server send] nonce", msg.nonce, 32);
            print_mid_hex("[server send] ciphertext", msg.ciphertext, 32);
            print_mid_hex("[server send] mac", msg.mac, 16);
            print_mid_hex("[server send] plaintext", plaintext, 32);
        #endif
    }

    void send_message(mpz_t plaintext_1, mpz_t plaintext_2, mpz_t text_share)
    {
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer send_timer;
        #endif

        // SRatchet(ck_s) as sender to obtain updated (ck_s, mk_s)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer sym_timer;
        #endif

        sratchet_send();

        #ifdef SIGNAL_TIMER_MODE
            sym_timer.stop_and_print("[server send] symmetric key ratchet");
        #endif

        SignalMessage msg;
        msg.rchpk = MontgomeryPoint::from_edwards(rchpk);

        {
            ECElement::Coordinate nonce_share;
            mpz_t nonce_local_share;
            mpz_init(nonce_local_share);

            generate_random_coordinate(nonce_share);
            coordinate2mpz(nonce_share, nonce_local_share);

            open_add_share_with_commitment(nonce_local_share, msg.nonce, p_modulus);

            mpz_mod_2exp(msg.nonce, msg.nonce, 128);
            mpz_clear(nonce_local_share);
        }

        // Encrypt(mk_s, pt, ad)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer encrypt_timer;
        #endif

        {
            emp_aes->encrypt_cbc_then_mac_public_mixed(
                mk_s,
                mac_key_s,
                msg.nonce,
                plaintext_1,
                plaintext_2,
                text_share,
                msg.ciphertext,
                msg.mac
            );
            msg.ciphertext_size = 48;
        }

        #ifdef SIGNAL_TIMER_MODE
            encrypt_timer.stop_and_print("[server] encrypt");
        #endif

        {
            octetStream os;
            msg.pack(os);
            client_connection.send_to_client(os);
        }

        #ifdef SIGNAL_TIMER_MODE
            send_timer.stop_and_print("[server] send");
        #endif

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[server send] nonce", msg.nonce, 32);
            print_mid_hex("[server send] ciphertext", msg.ciphertext, 32);
            print_mid_hex("[server send] mac", msg.mac, 16);
        #endif
    }

    void send_srauthn_message(mpz_t sid, mpz_t req, mpz_t r_local_share)
    {
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer send_timer;
        #endif

        // SRatchet(ck_s) as sender to obtain updated (ck_s, mk_s)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer sym_timer;
        #endif

        sratchet_send();

        #ifdef SIGNAL_TIMER_MODE
            sym_timer.stop_and_print("[server send] symmetric key ratchet");
            sratchet_seconds = sym_timer.elapsed_seconds();
        #endif

        SignalMessage msg;
        msg.rchpk = MontgomeryPoint::from_edwards(rchpk);

        {
            ECElement::Coordinate nonce_share;
            mpz_t nonce_local_share;
            mpz_init(nonce_local_share);

            generate_random_coordinate(nonce_share);
            coordinate2mpz(nonce_share, nonce_local_share);
            open_add_share_with_commitment(nonce_local_share, msg.nonce, p_modulus);
            mpz_mod_2exp(msg.nonce, msg.nonce, 128);

            mpz_clear(nonce_local_share);
        }

        // Encrypt(mk_s, pt, ad)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer encrypt_timer;
        #endif

        {
            emp_aes->encrypt_cbc_then_mac_public_srauthn(
                mk_s,
                mac_key_s,
                msg.nonce,
                sid,
                req,
                r_local_share,
                msg.ciphertext,
                msg.mac
            );
            msg.ciphertext_size = 48;
        }

        #ifdef SIGNAL_TIMER_MODE
            encrypt_timer.stop_and_print("[server] encrypt");
            setup_encrypt_seconds = encrypt_timer.elapsed_seconds();
        #endif

        {
            octetStream os;
            msg.pack(os);
            client_connection.send_to_client(os);
        }

        #ifdef SIGNAL_TIMER_MODE
            send_timer.stop_and_print("[server] send");
        #endif

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[server send SRAuthn] nonce", msg.nonce, 32);
            print_mid_hex("[server send SRAuthn] ciphertext", msg.ciphertext, 32);
            print_mid_hex("[server send SRAuthn] mac", msg.mac, 16);
        #endif
    }

    void send_auth_message(mpz_t sid,
                           mpz_t id,
                           mpz_t nonce_c_share,
                           mpz_t r_share)
    {
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer send_timer;
        #endif

        // SRatchet(ck_s) as sender to obtain updated (ck_s, mk_s)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer sym_timer;
        #endif

        sratchet_send();

        #ifdef SIGNAL_TIMER_MODE
            sym_timer.stop_and_print("[server send] symmetric key ratchet");
            sratchet_seconds = sym_timer.elapsed_seconds();
        #endif

        SignalMessage msg;
        msg.rchpk = MontgomeryPoint::from_edwards(rchpk);

        {
            ECElement::Coordinate nonce_share;
            mpz_t nonce_local_share;
            mpz_init(nonce_local_share);

            generate_random_coordinate(nonce_share);
            coordinate2mpz(nonce_share, nonce_local_share);

            open_add_share_with_commitment(nonce_local_share, msg.nonce, p_modulus);

            mpz_mod_2exp(msg.nonce, msg.nonce, 128);
            mpz_clear(nonce_local_share);
        }

        // Encrypt(mk_s, pt, ad)
        #ifdef SIGNAL_TIMER_MODE
            SignalTimer encrypt_timer;
        #endif

        {
            #ifdef SIGNAL_TIMER_MODE
                SignalTimer aes_circuit_timer;
            #endif

            emp_aes->encrypt_cbc_then_mac_public_auth(
                mk_s,
                mac_key_s,
                msg.nonce,
                sid,
                id,
                nonce_c_share,
                r_share,
                msg.ciphertext,
                msg.mac
            );
            msg.ciphertext_size = 64;

            #ifdef SIGNAL_TIMER_MODE
                aes_circuit_timer.stop_and_print("[server auth send] aes circuit");
            #endif
        }

        #ifdef SIGNAL_TIMER_MODE
            encrypt_timer.stop_and_print("[server] encrypt");
            setup_encrypt_seconds = encrypt_timer.elapsed_seconds();
        #endif

        {
            octetStream os;
            msg.pack(os);
            client_connection.send_to_client(os);
        }

        #ifdef SIGNAL_TIMER_MODE
            send_timer.stop_and_print("[server] send");
        #endif

        #ifdef SIGNAL_DEBUG_MODE
            print_mid_hex("[server send] nonce", msg.nonce, 32);
            print_mid_hex("[server send] ciphertext", msg.ciphertext, 32);
            print_mid_hex("[server send] mac", msg.mac, 16);
        #endif
    }

};

#endif
