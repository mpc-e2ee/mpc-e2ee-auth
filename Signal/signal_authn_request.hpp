#ifndef SIGNAL_AUTHN_REQUEST_HPP
#define SIGNAL_AUTHN_REQUEST_HPP

#include "signal_utils.hpp"

class SigningRequestAuthnClientInputMessage
{
public:
    mpz_t sid;
    mpz_t req;
    mpz_t main_server_1;
    mpz_t main_server_2;
    mpz_t backup_server;

    SigningRequestAuthnClientInputMessage()
    {
        mpz_inits(sid, req, main_server_1, main_server_2, backup_server, NULL);
    }

    SigningRequestAuthnClientInputMessage(int main_server_1_value,
                                          int main_server_2_value,
                                          int backup_server_value)
    {
        mpz_inits(sid, req, main_server_1, main_server_2, backup_server, NULL);
        generate_random_mpz(sid, 16);
        mpz_set_str(req, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 16);
        mpz_set_ui(main_server_1, main_server_1_value);
        mpz_set_ui(main_server_2, main_server_2_value);
        mpz_set_ui(backup_server, backup_server_value);
    }

    ~SigningRequestAuthnClientInputMessage()
    {
        mpz_clears(sid, req, main_server_1, main_server_2, backup_server, NULL);
    }

    void pack(octetStream& os)
    {
        pack_mpz(sid, os);
        pack_mpz(req, os);
        pack_mpz(main_server_1, os);
        pack_mpz(main_server_2, os);
        pack_mpz(backup_server, os);
    }

    void unpack(octetStream& os)
    {
        unpack_mpz(sid, os);
        unpack_mpz(req, os);
        unpack_mpz(main_server_1, os);
        unpack_mpz(main_server_2, os);
        unpack_mpz(backup_server, os);
    }

    void print() const
    {
        std::cout << "Signing-Request-Authentication Input Message:" << std::endl;
        print_mid_hex("Session ID", sid);
        print_mid_hex("Signing Request", req);
        print_mid_hex("Main Server 1", main_server_1);
        print_mid_hex("Main Server 2", main_server_2);
        print_mid_hex("Backup Server", backup_server);
    }
};

class AuthenticationClientInputMessage
{
public:
    mpz_t sid;
    mpz_t id;
    mpz_t nonce;
    mpz_t main_server_1;
    mpz_t main_server_2;
    mpz_t backup_server;
    bool has_nonce;

    AuthenticationClientInputMessage()
        : has_nonce(false)
    {
        mpz_inits(
            sid, id, nonce, main_server_1, main_server_2, backup_server, NULL);
    }

    AuthenticationClientInputMessage(int main_server_1_value,
                                     int main_server_2_value,
                                     int backup_server_value)
        : has_nonce(false)
    {
        mpz_inits(
            sid, id, nonce, main_server_1, main_server_2, backup_server, NULL);
        generate_random_mpz(sid, 16);
        mpz_set_str(id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 16);
        mpz_set_ui(main_server_1, main_server_1_value);
        mpz_set_ui(main_server_2, main_server_2_value);
        mpz_set_ui(backup_server, backup_server_value);
    }

    ~AuthenticationClientInputMessage()
    {
        mpz_clears(
            sid, id, nonce, main_server_1, main_server_2, backup_server, NULL);
    }

    void refresh_nonce(size_t byte_len = 16)
    {
        generate_random_mpz(nonce, byte_len);
        has_nonce = true;
    }

    void pack(octetStream& os, bool include_nonce)
    {
        pack_mpz(sid, os);
        pack_mpz(id, os);
        pack_mpz(main_server_1, os);
        pack_mpz(main_server_2, os);
        pack_mpz(backup_server, os);
        if (include_nonce)
            pack_mpz(nonce, os);
    }

    void unpack(octetStream& os, int current_id)
    {
        unpack_mpz(sid, os);
        unpack_mpz(id, os);
        unpack_mpz(main_server_1, os);
        unpack_mpz(main_server_2, os);
        unpack_mpz(backup_server, os);
        has_nonce = current_id == mpz2int(main_server_1) ||
                    current_id == mpz2int(main_server_2);
        if (has_nonce)
            unpack_mpz(nonce, os);
    }

    void print() const
    {
        std::cout << "Authentication Input Message:" << std::endl;
        print_mid_hex("Session ID", sid);
        print_mid_hex("Identity", id);
        if (has_nonce)
            print_mid_hex("Nonce Share", nonce);
        print_mid_hex("Main Server 1", main_server_1);
        print_mid_hex("Main Server 2", main_server_2);
        print_mid_hex("Backup Server", backup_server);
    }
};

#endif // SIGNAL_AUTHN_REQUEST_HPP
