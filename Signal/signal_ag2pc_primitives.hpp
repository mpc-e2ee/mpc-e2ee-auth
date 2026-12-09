#ifndef SIGNAL_AG2PC_PRIMITIVES_HPP
#define SIGNAL_AG2PC_PRIMITIVES_HPP

#include "signal_ag2pc.hpp"

#include <cstddef>
#include <gmp.h>

// AG2PC-backed protocol primitives.  Each class wraps one family of
// Bristol circuits (HKDF, AES, commitment, PRF) behind a small mpz-based
// interface; all of them share the same session/port convention.

class SignalEmpHkdf
{
private:
    int server_id_;
    int emp_port_base_;

public:
    SignalEmpHkdf(int server_id, int port_base);
    ~SignalEmpHkdf();

    int server_id() const;
    int port_base() const;

    // Compatibility helpers backed by the generic AG2PC preprocessing pool.
    void preprocess_hkdf_m(std::size_t count = 1);
    std::size_t preprocessed_hkdf_m_count() const;

    void hkdf_m_local(
        const mpz_t ck_local_share,
        mpz_t ck1_local_out,
        mpz_t mk_local_out,
        mpz_t mac_key_local_out);

    void hkdf_r_local(
        const mpz_t rk_local_share,
        const mpz_t dhx_local_share,
        mpz_t out_rk_local,
        mpz_t out_ck_local);

    // Two sequential hkdf_r_local calls in a single EMP session.
    // Step 1: (rk_share, dhx_share) -> (out_rk1, out_ck1)
    // Step 2: (out_rk1, dhx_share) -> (out_rk2, out_ck2)
    void hkdf_r_local_double(
        const mpz_t rk_local_share,
        const mpz_t dhx_local_share,
        mpz_t out_rk1_local,
        mpz_t out_ck1_local,
        mpz_t out_rk2_local,
        mpz_t out_ck2_local);

    void hkdf_r_init_phase_local(
        const mpz_t x0_local_share,
        const mpz_t x1_local_share,
        const mpz_t x2_local_share,
        const mpz_t x3_local_share,
        mpz_t out0_local,
        mpz_t out1_local);

    void hkdf_r_init_phase_2_local(
        const mpz_t x0_local_share,
        const mpz_t x1_local_share,
        mpz_t out0_local,
        mpz_t out1_local);

    // X3DH initialization followed by the first asymmetric-ratchet update
    // in one AG2PC session. The first four inputs initialize the root key;
    // x4 is the ratchet DH coordinate used by the dependent second HKDF.
    void hkdf_r_init_combined_local(
        const mpz_t x0_local_share,
        const mpz_t x1_local_share,
        const mpz_t x2_local_share,
        const mpz_t x3_local_share,
        const mpz_t x4_local_share,
        mpz_t out_rk_local,
        mpz_t out_ck_local);
};

class SignalEmpAES
{
private:
    int server_id_;
    int emp_port_base_;

public:
    SignalEmpAES(int server_id, int port_base);
    ~SignalEmpAES();

    int server_id() const;
    int port_base() const;

    void encrypt_cbc_then_mac_public(
        const mpz_t message_key_local_share,
        const mpz_t mac_key_local_share,
        const mpz_t nonce_counter,
        const mpz_t plaintext,
        mpz_t ciphertext_out,
        mpz_t mac_out);

    // Variable-length form used by the Signal-in-SMPC encryption benchmark.
    // The public plaintext is still supplied by both parties and checked for
    // equality inside the circuit, exactly like the production 128-bit form.
    void preprocess_encrypt_cbc_then_mac_public(
        size_t plaintext_bit_len,
        std::size_t count = 1);

    std::size_t preprocessed_encrypt_cbc_then_mac_public_count(
        size_t plaintext_bit_len) const;

    void encrypt_cbc_then_mac_public_sized(
        const mpz_t message_key_local_share,
        const mpz_t mac_key_local_share,
        const mpz_t nonce_counter,
        const mpz_t plaintext,
        size_t plaintext_bit_len,
        mpz_t ciphertext_out,
        mpz_t mac_out);

    void encrypt_cbc_then_mac_public_mixed(
        const mpz_t message_key_local_share,
        const mpz_t mac_key_local_share,
        const mpz_t nonce_counter,
        const mpz_t plaintext_1,
        const mpz_t plaintext_2,
        const mpz_t text_share,
        mpz_t ciphertext_out,
        mpz_t mac_out);

    void encrypt_cbc_then_mac_public_auth(
        const mpz_t message_key_local_share,
        const mpz_t mac_key_local_share,
        const mpz_t nonce_counter,
        const mpz_t sid,
        const mpz_t id,
        const mpz_t nonce_c_share,
        const mpz_t r_share,
        mpz_t ciphertext_out,
        mpz_t mac_out);

    void encrypt_cbc_then_mac_public_srauthn(
        const mpz_t message_key_local_share,
        const mpz_t mac_key_local_share,
        const mpz_t nonce_counter,
        const mpz_t sid,
        const mpz_t req,
        const mpz_t r_local_share,
        mpz_t ciphertext_out,
        mpz_t mac_out);

    bool decrypt_cbc_then_mac_public(
        const mpz_t message_key_local_share,
        const mpz_t mac_key_local_share,
        const mpz_t nonce_counter,
        const mpz_t ciphertext,
        size_t ciphertext_bit_len,
        const mpz_t received_mac,
        mpz_t plaintext_out,
        mpz_t mac_out);
};

class SignalEmpCommit
{
private:
    int server_id_;
    int emp_port_base_;

public:
    SignalEmpCommit(int server_id, int port_base);
    ~SignalEmpCommit();

    int server_id() const;
    int port_base() const;

    void chainsha256_round_2_local(mpz_srcptr msg_1,
                                   mpz_srcptr msg_2,
                                   mpz_srcptr msg_3_local_share,
                                   mpz_t out_commitment,
                                   size_t bit_len = 256);

    void commit_srauthn_message_local(mpz_srcptr sid,
                                      mpz_srcptr req,
                                      mpz_srcptr r_local_share,
                                      mpz_t out_commitment,
                                      size_t bit_len = 128);
};

class SignalEmpPrf
{
private:
    int server_id_;
    int emp_port_base_;

public:
    SignalEmpPrf(int server_id, int port_base);
    ~SignalEmpPrf();

    void generate_authn_credentials(mpz_srcptr nonce_share,
                                    mpz_srcptr r_share,
                                    int alice_server,
                                    int bob_server,
                                    int backup_server,
                                    mpz_t out_main_credential,
                                    mpz_t out_backup_credential_share);
};

#endif
