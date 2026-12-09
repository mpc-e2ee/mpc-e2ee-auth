#include "Signal/signal_ag2pc_primitives.hpp"

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

namespace
{

int parse_int(const char* text, const char* name)
{
    if (!text)
        throw std::invalid_argument(std::string("missing ") + name);
    char* end = nullptr;
    long value = std::strtol(text, &end, 10);
    if (*text == '\0' || (end && *end != '\0'))
        throw std::invalid_argument(std::string("invalid ") + name);
    return static_cast<int>(value);
}

void print_mpz(const char* name, mpz_srcptr value)
{
    char* hex = mpz_get_str(nullptr, 16, value);
    std::cout << name << "=" << hex << std::endl;
    std::free(hex);
}

void test_commit_srauthn(
    int party,
    int port,
    bool mismatch,
    bool high_shares,
    bool traced_shares)
{
    mpz_t sid, req, r_share, commitment;
    mpz_inits(sid, req, r_share, commitment, nullptr);
    mpz_set_str(sid, "0102030405060708090a0b0c0d0e0f10", 16);
    mpz_set_str(
        req,
        traced_shares
            ? "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            : "112233445566778899aabbccddeeff00",
        16);
    if (mismatch && party == 1)
        mpz_add_ui(req, req, 1);
    if (traced_shares)
        mpz_set_str(
            r_share,
            party == 0
                ? "5f48b5233fe2444e73f92db084f10217"
                : "16f7fd47e1021ff768d6df5d784be2a7",
            16);
    else if (high_shares)
        mpz_set_str(
            r_share,
            party == 0
                ? "fffffffffffffffffffffffffffffff0"
                : "30",
            16);
    else
        mpz_set_ui(r_share, party == 0 ? 5 : 7);

    SignalEmpCommit commit(party, port);
    commit.commit_srauthn_message_local(
        sid, req, r_share, commitment, 128);
    print_mpz("commitment", commitment);
    mpz_clears(sid, req, r_share, commitment, nullptr);
}

void test_aes(int party, int port)
{
    mpz_t key_share, mac_share, nonce, plaintext, ciphertext, mac;
    mpz_inits(
        key_share, mac_share, nonce, plaintext, ciphertext, mac, nullptr);
    mpz_set_str(
        key_share,
        party == 0
            ? "00112233445566778899aabbccddeeff"
            : "ffeeddccbbaa99887766554433221100",
        16);
    mpz_set_str(
        mac_share,
        party == 0
            ? "123456789abcdef00123456789abcdef"
            : "fedcba9876543210fedcba9876543210",
        16);
    mpz_set_str(nonce, "f1e1b6748e2283c78b91704a7aa98d34", 16);
    mpz_set_str(plaintext, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 16);

    SignalEmpAES aes(party, port);
    aes.encrypt_cbc_then_mac_public(
        key_share, mac_share, nonce, plaintext, ciphertext, mac);
    print_mpz("ciphertext", ciphertext);
    print_mpz("mac", mac);
    mpz_clears(
        key_share, mac_share, nonce, plaintext, ciphertext, mac, nullptr);
}

void test_aes_srauthn(int party, int port)
{
    mpz_t key_share, mac_share, nonce, sid, req, r_share, ciphertext, mac;
    mpz_inits(
        key_share,
        mac_share,
        nonce,
        sid,
        req,
        r_share,
        ciphertext,
        mac,
        nullptr);
    mpz_set_str(
        key_share,
        party == 0
            ? "00112233445566778899aabbccddeeff"
            : "ffeeddccbbaa99887766554433221100",
        16);
    mpz_set_str(
        mac_share,
        party == 0
            ? "123456789abcdef00123456789abcdef"
            : "fedcba9876543210fedcba9876543210",
        16);
    mpz_set_str(nonce, "f1e1b6748e2283c78b91704a7aa98d34", 16);
    mpz_set_str(sid, "0102030405060708090a0b0c0d0e0f10", 16);
    mpz_set_str(req, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 16);
    mpz_set_str(
        r_share,
        party == 0
            ? "fffffffffffffffffffffffffffffff0"
            : "30",
        16);

    SignalEmpAES aes(party, port);
    aes.encrypt_cbc_then_mac_public_srauthn(
        key_share,
        mac_share,
        nonce,
        sid,
        req,
        r_share,
        ciphertext,
        mac);
    print_mpz("ciphertext", ciphertext);
    print_mpz("mac", mac);
    mpz_clears(
        key_share,
        mac_share,
        nonce,
        sid,
        req,
        r_share,
        ciphertext,
        mac,
        nullptr);
}

void test_aes_decrypt(int party, int port, bool invalid_mac)
{
    mpz_t key_share, mac_share, nonce, ciphertext, received_mac;
    mpz_t plaintext, computed_mac;
    mpz_inits(
        key_share,
        mac_share,
        nonce,
        ciphertext,
        received_mac,
        plaintext,
        computed_mac,
        nullptr);
    mpz_set_str(
        key_share,
        party == 0
            ? "00112233445566778899aabbccddeeff"
            : "ffeeddccbbaa99887766554433221100",
        16);
    mpz_set_str(
        mac_share,
        party == 0
            ? "123456789abcdef00123456789abcdef"
            : "fedcba9876543210fedcba9876543210",
        16);
    mpz_set_str(nonce, "f1e1b6748e2283c78b91704a7aa98d34", 16);
    mpz_set_str(ciphertext, "6fa05edbcd943016266bf559a4a5f034", 16);
    mpz_set_str(received_mac, "ab0bca2a155bb599", 16);
    if (invalid_mac)
        mpz_add_ui(received_mac, received_mac, 1);

    SignalEmpAES aes(party, port);
    const bool valid = aes.decrypt_cbc_then_mac_public(
        key_share,
        mac_share,
        nonce,
        ciphertext,
        128,
        received_mac,
        plaintext,
        computed_mac);
    std::cout << "valid=" << valid << std::endl;
    print_mpz("plaintext", plaintext);
    print_mpz("computed_mac", computed_mac);
    mpz_clears(
        key_share,
        mac_share,
        nonce,
        ciphertext,
        received_mac,
        plaintext,
        computed_mac,
        nullptr);
}

void test_authn_credentials(int party, int port)
{
    mpz_t nonce_share, r_share, main_credential, backup_share;
    mpz_inits(
        nonce_share, r_share, main_credential, backup_share, nullptr);
    mpz_set_ui(nonce_share, party == 0 ? 11 : 13);
    mpz_set_ui(r_share, party == 0 ? 17 : 19);

    SignalEmpPrf prf(party, port);
    prf.generate_authn_credentials(
        nonce_share,
        r_share,
        0,
        1,
        2,
        main_credential,
        backup_share);
    print_mpz("main_credential", main_credential);
    print_mpz("backup_credential_share", backup_share);
    mpz_clears(
        nonce_share, r_share, main_credential, backup_share, nullptr);
}

void test_hkdf_r(int party, int port)
{
    mpz_t rk_share, dh_share, rk_out, ck_out;
    mpz_inits(rk_share, dh_share, rk_out, ck_out, nullptr);
    mpz_set_ui(rk_share, party == 0 ? 23 : 29);
    mpz_set_ui(dh_share, party == 0 ? 31 : 37);

    SignalEmpHkdf hkdf(party, port);
    hkdf.hkdf_r_local(rk_share, dh_share, rk_out, ck_out);
    print_mpz("rk_share", rk_out);
    print_mpz("ck_share", ck_out);
    mpz_clears(rk_share, dh_share, rk_out, ck_out, nullptr);
}

void test_hkdf_m_preprocessed(int party, int port)
{
    mpz_t ck_share, next_ck_share, mk_share, mac_share;
    mpz_inits(
        ck_share, next_ck_share, mk_share, mac_share, nullptr);
    mpz_set_ui(ck_share, party == 0 ? 41 : 43);

    SignalEmpHkdf hkdf(party, port);
    hkdf.preprocess_hkdf_m();
    if (hkdf.preprocessed_hkdf_m_count() != 1)
        throw std::runtime_error("hkdf-m preprocessing was not retained");

    hkdf.hkdf_m_local(
        ck_share, next_ck_share, mk_share, mac_share);
    if (hkdf.preprocessed_hkdf_m_count() != 0)
        throw std::runtime_error("hkdf-m preprocessing was not consumed");

    print_mpz("next_ck_share", next_ck_share);
    print_mpz("mk_share", mk_share);
    print_mpz("mac_share", mac_share);
    mpz_clears(
        ck_share, next_ck_share, mk_share, mac_share, nullptr);
}

} // namespace

int main(int argc, const char** argv)
{
    if (argc != 4)
    {
        std::cerr << "usage: " << argv[0]
                  << " <party:0|1> <port-base> "
                     "<commit|commit-high|commit-trace|commit-mismatch|"
                     "aes|aes-decrypt|"
                     "aes-decrypt-bad-mac|aes-srauthn|"
                     "authn-credentials|hkdf|hkdf-m-preprocessed>\n";
        return 2;
    }

    const int party = parse_int(argv[1], "party");
    const int port = parse_int(argv[2], "port");
    const std::string mode = argv[3];
    if (party != 0 && party != 1)
        throw std::invalid_argument("party must be 0 or 1");

    if (mode == "commit")
        test_commit_srauthn(party, port, false, false, false);
    else if (mode == "commit-high")
        test_commit_srauthn(party, port, false, true, false);
    else if (mode == "commit-trace")
        test_commit_srauthn(party, port, false, false, true);
    else if (mode == "commit-mismatch")
        test_commit_srauthn(party, port, true, false, false);
    else if (mode == "aes")
        test_aes(party, port);
    else if (mode == "aes-decrypt")
        test_aes_decrypt(party, port, false);
    else if (mode == "aes-decrypt-bad-mac")
        test_aes_decrypt(party, port, true);
    else if (mode == "aes-srauthn")
        test_aes_srauthn(party, port);
    else if (mode == "authn-credentials")
        test_authn_credentials(party, port);
    else if (mode == "hkdf")
        test_hkdf_r(party, port);
    else if (mode == "hkdf-m-preprocessed")
        test_hkdf_m_preprocessed(party, port);
    else
        throw std::invalid_argument("unknown primitive test mode");
    return 0;
}
