#include "signal_ag2pc_primitives.hpp"

#include "signal_ag2pc.hpp"

#include <emp-tool/utils/constants.h>

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace
{

constexpr int authn_credential_transfer_port = 18200;

void write_exact(int fd, const std::uint8_t* data, std::size_t size)
{
    while (size > 0)
    {
        const ssize_t written = ::send(fd, data, size, MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            throw std::runtime_error("Authn credential transfer send failed");
        data += written;
        size -= static_cast<std::size_t>(written);
    }
}

void read_exact(int fd, std::uint8_t* data, std::size_t size)
{
    while (size > 0)
    {
        const ssize_t received = ::recv(fd, data, size, 0);
        if (received < 0 && errno == EINTR)
            continue;
        if (received <= 0)
            throw std::runtime_error("Authn credential transfer receive failed");
        data += received;
        size -= static_cast<std::size_t>(received);
    }
}

std::array<std::uint8_t, 33> receive_masked_authn_credential()
{
    const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0)
        throw std::runtime_error("cannot create Authn credential listener");
    int reuse = 1;
    ::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(authn_credential_transfer_port);
    if (::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
        ::listen(listener, 1) != 0)
    {
        ::close(listener);
        throw std::runtime_error("cannot listen for Authn credential transfer");
    }
    const int peer = ::accept(listener, nullptr, nullptr);
    ::close(listener);
    if (peer < 0)
        throw std::runtime_error("cannot accept Authn credential transfer");
    std::array<std::uint8_t, 33> packet{};
    try
    {
        read_exact(peer, packet.data(), packet.size());
        ::close(peer);
    }
    catch (...)
    {
        ::close(peer);
        throw;
    }
    return packet;
}

void send_masked_authn_credential(mpz_srcptr value, bool roles_valid)
{
    std::array<std::uint8_t, 33> packet{};
    std::size_t written = 0;
    mpz_export(packet.data(), &written, -1, 1, 0, 0, value);
    packet[32] = roles_valid ? 1 : 0;

    const int peer = ::socket(AF_INET, SOCK_STREAM, 0);
    if (peer < 0)
        throw std::runtime_error("cannot create Authn credential transfer socket");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(authn_credential_transfer_port);
    bool connected = false;
    for (int attempt = 0; attempt < 500; ++attempt)
    {
        if (::connect(
                peer,
                reinterpret_cast<sockaddr*>(&address),
                sizeof(address)) == 0)
        {
            connected = true;
            break;
        }
        if (errno != ECONNREFUSED && errno != EINTR)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (!connected)
    {
        ::close(peer);
        throw std::runtime_error("cannot connect for Authn credential transfer");
    }
    try
    {
        write_exact(peer, packet.data(), packet.size());
        ::close(peer);
    }
    catch (...)
    {
        ::close(peer);
        throw;
    }
}

void append_share(std::vector<std::uint8_t>& input, mpz_srcptr share)
{
    signal_ag2pc::append_mpz_bits(input, share, 256);
}

void append_fresh_masks(std::vector<std::uint8_t>& input,
                        std::vector<mpz_ptr> masks)
{
    for (auto mask : masks)
    {
        signal_ag2pc::random_mpz_bits(mask, 256);
        signal_ag2pc::append_mpz_bits(input, mask, 256);
    }
}

void assign_masked_outputs(
    const signal_ag2pc::Session& session,
    const std::vector<std::uint8_t>& output,
    const std::vector<mpz_ptr>& masks,
    const std::vector<mpz_ptr>& destinations)
{
    if (masks.size() != destinations.size())
        throw std::invalid_argument("HKDF mask/output count mismatch");

    for (std::size_t i = 0; i < destinations.size(); ++i)
    {
        if (session.protocol_party() == emp::ALICE)
            mpz_set(destinations[i], masks[i]);
        else
            signal_ag2pc::bits_to_mpz(
                output, i * 256, 256, destinations[i]);
    }
}

} // namespace

SignalEmpHkdf::SignalEmpHkdf(int server_id, int port_base)
    : server_id_(server_id),
      emp_port_base_(port_base)
{
}

SignalEmpHkdf::~SignalEmpHkdf() = default;

int SignalEmpHkdf::server_id() const
{
    return server_id_;
}

int SignalEmpHkdf::port_base() const
{
    return emp_port_base_;
}

void SignalEmpHkdf::preprocess_hkdf_m(std::size_t count)
{
    const auto& spec = signal_ag2pc::circuit_spec("hkdf-m");
    signal_ag2pc::Session session(server_id_, 1, emp_port_base_);
    session.preprocess(spec, count);
}

std::size_t SignalEmpHkdf::preprocessed_hkdf_m_count() const
{
    const auto& spec = signal_ag2pc::circuit_spec("hkdf-m");
    signal_ag2pc::Session session(server_id_, 1, emp_port_base_);
    return session.preprocessed_count(spec);
}

void SignalEmpHkdf::hkdf_m_local(
    const mpz_t ck_local_share,
    mpz_t ck1_local_out,
    mpz_t mk_local_out,
    mpz_t mac_key_local_out)
{
    const auto& spec = signal_ag2pc::circuit_spec("hkdf-m");
    signal_ag2pc::Session session(server_id_, 1, emp_port_base_);
    std::vector<std::uint8_t> input;
    append_share(input, ck_local_share);

    mpz_t ck_mask, mk_mask, mac_mask;
    mpz_inits(ck_mask, mk_mask, mac_mask, nullptr);
    if (session.protocol_party() == emp::ALICE)
        append_fresh_masks(input, {ck_mask, mk_mask, mac_mask});

    auto output = session.run(spec, input);
    assign_masked_outputs(
        session,
        output,
        {ck_mask, mk_mask, mac_mask},
        {ck1_local_out, mk_local_out, mac_key_local_out});
    mpz_clears(ck_mask, mk_mask, mac_mask, nullptr);
}

void SignalEmpHkdf::hkdf_r_local(
    const mpz_t rk_local_share,
    const mpz_t dhx_local_share,
    mpz_t out_rk_local,
    mpz_t out_ck_local)
{
    const auto& spec = signal_ag2pc::circuit_spec("hkdf-r");
    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 1);
    std::vector<std::uint8_t> input;
    append_share(input, rk_local_share);
    append_share(input, dhx_local_share);

    mpz_t rk_mask, ck_mask;
    mpz_inits(rk_mask, ck_mask, nullptr);
    if (session.protocol_party() == emp::ALICE)
        append_fresh_masks(input, {rk_mask, ck_mask});

    auto output = session.run(spec, input);
    assign_masked_outputs(
        session,
        output,
        {rk_mask, ck_mask},
        {out_rk_local, out_ck_local});
    mpz_clears(rk_mask, ck_mask, nullptr);
}

void SignalEmpHkdf::hkdf_r_local_double(
    const mpz_t rk_local_share,
    const mpz_t dhx_local_share,
    mpz_t out_rk1_local,
    mpz_t out_ck1_local,
    mpz_t out_rk2_local,
    mpz_t out_ck2_local)
{
    const auto& spec =
        signal_ag2pc::circuit_spec("hkdf-r-double");
    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 1);
    std::vector<std::uint8_t> input;
    append_share(input, rk_local_share);
    append_share(input, dhx_local_share);

    mpz_t rk1_mask, ck1_mask, rk2_mask, ck2_mask;
    mpz_inits(
        rk1_mask, ck1_mask, rk2_mask, ck2_mask, nullptr);
    if (session.protocol_party() == emp::ALICE)
        append_fresh_masks(
            input, {rk1_mask, ck1_mask, rk2_mask, ck2_mask});

    auto output = session.run(spec, input);
    assign_masked_outputs(
        session,
        output,
        {rk1_mask, ck1_mask, rk2_mask, ck2_mask},
        {out_rk1_local, out_ck1_local, out_rk2_local, out_ck2_local});
    mpz_clears(
        rk1_mask, ck1_mask, rk2_mask, ck2_mask, nullptr);
}

void SignalEmpHkdf::hkdf_r_init_phase_local(
    const mpz_t x0_local_share,
    const mpz_t x1_local_share,
    const mpz_t x2_local_share,
    const mpz_t x3_local_share,
    mpz_t out0_local,
    mpz_t out1_local)
{
    const auto& spec = signal_ag2pc::circuit_spec("hkdf-r-init");
    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 2);
    std::vector<std::uint8_t> input;
    append_share(input, x0_local_share);
    append_share(input, x1_local_share);
    append_share(input, x2_local_share);
    append_share(input, x3_local_share);

    mpz_t out0_mask, out1_mask;
    mpz_inits(out0_mask, out1_mask, nullptr);
    if (session.protocol_party() == emp::ALICE)
        append_fresh_masks(input, {out0_mask, out1_mask});

    auto output = session.run(spec, input);
    assign_masked_outputs(
        session,
        output,
        {out0_mask, out1_mask},
        {out0_local, out1_local});
    mpz_clears(out0_mask, out1_mask, nullptr);
}

void SignalEmpHkdf::hkdf_r_init_phase_2_local(
    const mpz_t x0_local_share,
    const mpz_t x1_local_share,
    mpz_t out0_local,
    mpz_t out1_local)
{
    const auto& spec =
        signal_ag2pc::circuit_spec("hkdf-r-init-2");
    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 3);
    std::vector<std::uint8_t> input;
    append_share(input, x0_local_share);
    append_share(input, x1_local_share);

    mpz_t out0_mask, out1_mask;
    mpz_inits(out0_mask, out1_mask, nullptr);
    if (session.protocol_party() == emp::ALICE)
        append_fresh_masks(input, {out0_mask, out1_mask});

    auto output = session.run(spec, input);
    assign_masked_outputs(
        session,
        output,
        {out0_mask, out1_mask},
        {out0_local, out1_local});
    mpz_clears(out0_mask, out1_mask, nullptr);
}

void SignalEmpHkdf::hkdf_r_init_combined_local(
    const mpz_t x0_local_share,
    const mpz_t x1_local_share,
    const mpz_t x2_local_share,
    const mpz_t x3_local_share,
    const mpz_t x4_local_share,
    mpz_t out_rk_local,
    mpz_t out_ck_local)
{
    const auto& spec =
        signal_ag2pc::circuit_spec("hkdf-r-init-combined");
    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 2);
    std::vector<std::uint8_t> input;
    append_share(input, x0_local_share);
    append_share(input, x1_local_share);
    append_share(input, x2_local_share);
    append_share(input, x3_local_share);
    append_share(input, x4_local_share);

    mpz_t rk_mask, ck_mask;
    mpz_inits(rk_mask, ck_mask, nullptr);
    if (session.protocol_party() == emp::ALICE)
        append_fresh_masks(input, {rk_mask, ck_mask});

    auto output = session.run(spec, input);
    assign_masked_outputs(
        session,
        output,
        {rk_mask, ck_mask},
        {out_rk_local, out_ck_local});
    mpz_clears(rk_mask, ck_mask, nullptr);
}

namespace
{

void append_keys(std::vector<std::uint8_t>& input,
                 mpz_srcptr message_key_local_share,
                 mpz_srcptr mac_key_local_share)
{
    signal_ag2pc::append_mpz_bits(input, message_key_local_share, 256);
    signal_ag2pc::append_mpz_bits(input, mac_key_local_share, 256);
}

void unpack_encryption_output(
    const std::vector<std::uint8_t>& output,
    std::size_t ciphertext_bits,
    mpz_t ciphertext_out,
    mpz_t mac_out)
{
    const std::size_t valid_offset = ciphertext_bits + 64;
    if (!output.at(valid_offset))
        throw std::runtime_error(
            "public AES inputs mismatch between AG2PC parties");
    signal_ag2pc::bits_to_mpz(
        output, 0, ciphertext_bits, ciphertext_out);
    signal_ag2pc::bits_to_mpz(
        output, ciphertext_bits, 64, mac_out);
}

const signal_ag2pc::CircuitSpec& encryption_spec(
    std::size_t plaintext_bit_len)
{
    switch (plaintext_bit_len)
    {
        case 128:
        case 256:
        case 512:
        case 1024:
        case 2048:
        case 4096:
        case 8192:
            break;
        default:
            throw std::invalid_argument(
                "AG2PC AES encrypt supports 128, 256, 512, 1024, 2048, "
                "4096, or 8192 bits");
    }
    return signal_ag2pc::circuit_spec(
        "aes-encrypt-" + std::to_string(plaintext_bit_len));
}

} // namespace

SignalEmpAES::SignalEmpAES(int server_id, int port_base)
    : server_id_(server_id),
      emp_port_base_(port_base)
{
}

SignalEmpAES::~SignalEmpAES() = default;

int SignalEmpAES::server_id() const
{
    return server_id_;
}

int SignalEmpAES::port_base() const
{
    return emp_port_base_;
}

void SignalEmpAES::encrypt_cbc_then_mac_public(
    const mpz_t message_key_local_share,
    const mpz_t mac_key_local_share,
    const mpz_t nonce_counter,
    const mpz_t plaintext,
    mpz_t ciphertext_out,
    mpz_t mac_out)
{
    const auto& spec = signal_ag2pc::circuit_spec("aes-encrypt-128");
    std::vector<std::uint8_t> input;
    append_keys(input, message_key_local_share, mac_key_local_share);
    signal_ag2pc::append_mpz_bits(input, nonce_counter, 128);
    signal_ag2pc::append_mpz_bits(input, plaintext, 128);

    signal_ag2pc::Session session(server_id_, 1, emp_port_base_);
    unpack_encryption_output(
        session.run(spec, input), 128, ciphertext_out, mac_out);
}

void SignalEmpAES::preprocess_encrypt_cbc_then_mac_public(
    size_t plaintext_bit_len,
    std::size_t count)
{
    const auto& spec = encryption_spec(plaintext_bit_len);
    signal_ag2pc::Session session(server_id_, 1, emp_port_base_);
    session.preprocess(spec, count);
}

std::size_t SignalEmpAES::preprocessed_encrypt_cbc_then_mac_public_count(
    size_t plaintext_bit_len) const
{
    const auto& spec = encryption_spec(plaintext_bit_len);
    signal_ag2pc::Session session(server_id_, 1, emp_port_base_);
    return session.preprocessed_count(spec);
}

void SignalEmpAES::encrypt_cbc_then_mac_public_sized(
    const mpz_t message_key_local_share,
    const mpz_t mac_key_local_share,
    const mpz_t nonce_counter,
    const mpz_t plaintext,
    size_t plaintext_bit_len,
    mpz_t ciphertext_out,
    mpz_t mac_out)
{
    const auto& spec = encryption_spec(plaintext_bit_len);
    std::vector<std::uint8_t> input;
    append_keys(input, message_key_local_share, mac_key_local_share);
    signal_ag2pc::append_mpz_bits(input, nonce_counter, 128);
    signal_ag2pc::append_mpz_bits(
        input, plaintext, plaintext_bit_len);

    signal_ag2pc::Session session(server_id_, 1, emp_port_base_);
    unpack_encryption_output(
        session.run(spec, input),
        plaintext_bit_len,
        ciphertext_out,
        mac_out);
}

void SignalEmpAES::encrypt_cbc_then_mac_public_mixed(
    const mpz_t message_key_local_share,
    const mpz_t mac_key_local_share,
    const mpz_t nonce_counter,
    const mpz_t plaintext_1,
    const mpz_t plaintext_2,
    const mpz_t text_share,
    mpz_t ciphertext_out,
    mpz_t mac_out)
{
    const auto& spec =
        signal_ag2pc::circuit_spec("aes-encrypt-mixed-384");
    std::vector<std::uint8_t> input;
    append_keys(input, message_key_local_share, mac_key_local_share);
    signal_ag2pc::append_mpz_bits(input, nonce_counter, 128);
    signal_ag2pc::append_mpz_bits(input, plaintext_1, 128);
    signal_ag2pc::append_mpz_bits(input, plaintext_2, 128);
    signal_ag2pc::append_mpz_bits(input, text_share, 128);

    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 2);
    unpack_encryption_output(
        session.run(spec, input), 384, ciphertext_out, mac_out);
}

void SignalEmpAES::encrypt_cbc_then_mac_public_auth(
    const mpz_t message_key_local_share,
    const mpz_t mac_key_local_share,
    const mpz_t nonce_counter,
    const mpz_t sid,
    const mpz_t id,
    const mpz_t nonce_c_share,
    const mpz_t r_share,
    mpz_t ciphertext_out,
    mpz_t mac_out)
{
    const auto& spec =
        signal_ag2pc::circuit_spec("aes-encrypt-auth-512");
    std::vector<std::uint8_t> input;
    append_keys(input, message_key_local_share, mac_key_local_share);
    signal_ag2pc::append_mpz_bits(input, nonce_counter, 128);
    signal_ag2pc::append_mpz_bits(input, sid, 128);
    signal_ag2pc::append_mpz_bits(input, id, 128);
    signal_ag2pc::append_mpz_bits(input, nonce_c_share, 128);
    signal_ag2pc::append_mpz_bits(input, r_share, 128);

    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 3);
    unpack_encryption_output(
        session.run_at_port(
            spec, input, emp_port_base_ + 3),
        512,
        ciphertext_out,
        mac_out);
}

void SignalEmpAES::encrypt_cbc_then_mac_public_srauthn(
    const mpz_t message_key_local_share,
    const mpz_t mac_key_local_share,
    const mpz_t nonce_counter,
    const mpz_t sid,
    const mpz_t req,
    const mpz_t r_local_share,
    mpz_t ciphertext_out,
    mpz_t mac_out)
{
    const auto& spec =
        signal_ag2pc::circuit_spec("aes-encrypt-srauthn-384");
    std::vector<std::uint8_t> input;
    append_keys(input, message_key_local_share, mac_key_local_share);
    signal_ag2pc::append_mpz_bits(input, nonce_counter, 128);
    signal_ag2pc::append_mpz_bits(input, sid, 128);
    signal_ag2pc::append_mpz_bits(input, req, 128);
    signal_ag2pc::append_mpz_bits(input, r_local_share, 128);

    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 5);
    unpack_encryption_output(
        session.run(spec, input), 384, ciphertext_out, mac_out);
}

bool SignalEmpAES::decrypt_cbc_then_mac_public(
    const mpz_t message_key_local_share,
    const mpz_t mac_key_local_share,
    const mpz_t nonce_counter,
    const mpz_t ciphertext,
    size_t ciphertext_bit_len,
    const mpz_t received_mac,
    mpz_t plaintext_out,
    mpz_t mac_out)
{
    if (ciphertext_bit_len != 128 &&
        ciphertext_bit_len != 256 &&
        ciphertext_bit_len != 384)
        throw std::invalid_argument(
            "AG2PC AES decrypt supports 128, 256, or 384 bits");

    const std::string name =
        "aes-decrypt-" + std::to_string(ciphertext_bit_len);
    const auto& spec = signal_ag2pc::circuit_spec(name);
    std::vector<std::uint8_t> input;
    append_keys(input, message_key_local_share, mac_key_local_share);
    signal_ag2pc::append_mpz_bits(input, nonce_counter, 128);
    signal_ag2pc::append_mpz_bits(
        input, ciphertext, ciphertext_bit_len);
    signal_ag2pc::append_mpz_bits(input, received_mac, 64);

    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 1);
    auto output = session.run(spec, input);
    signal_ag2pc::bits_to_mpz(
        output, 0, ciphertext_bit_len, plaintext_out);
    signal_ag2pc::bits_to_mpz(
        output, ciphertext_bit_len, 64, mac_out);
    return output.at(ciphertext_bit_len + 64) != 0;
}

SignalEmpCommit::SignalEmpCommit(int server_id, int port_base)
    : server_id_(server_id),
      emp_port_base_(port_base)
{
}

SignalEmpCommit::~SignalEmpCommit() = default;

int SignalEmpCommit::server_id() const
{
    return server_id_;
}

int SignalEmpCommit::port_base() const
{
    return emp_port_base_;
}

void SignalEmpCommit::chainsha256_round_2_local(
    mpz_srcptr msg_1,
    mpz_srcptr msg_2,
    mpz_srcptr msg_3_local_share,
    mpz_t out_commitment,
    size_t bit_len)
{
    if (bit_len != 128)
        throw std::invalid_argument(
            "AG2PC commit-round2 currently supports 128-bit inputs");

    const auto& spec =
        signal_ag2pc::circuit_spec("commit-round2-128");
    std::vector<std::uint8_t> input;
    signal_ag2pc::append_mpz_bits(input, msg_1, 128);
    signal_ag2pc::append_mpz_bits(input, msg_2, 128);
    signal_ag2pc::append_mpz_bits(input, msg_3_local_share, 128);

    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 4);
    auto output = session.run(spec, input);
    if (!output.at(256))
        throw std::runtime_error("msg_1/msg_2 mismatch between parties");
    signal_ag2pc::bits_to_mpz(output, 0, 256, out_commitment);
}

void SignalEmpCommit::commit_srauthn_message_local(
    mpz_srcptr sid,
    mpz_srcptr req,
    mpz_srcptr r_local_share,
    mpz_t out_commitment,
    size_t bit_len)
{
    if (bit_len != 128)
        throw std::invalid_argument(
            "AG2PC SRAuthn commitment currently supports 128-bit inputs");

    const auto& spec = signal_ag2pc::circuit_spec("commit-srauthn-384");
    std::vector<std::uint8_t> input;
    signal_ag2pc::append_mpz_bits(input, sid, 128);
    signal_ag2pc::append_mpz_bits(input, req, 128);
    signal_ag2pc::append_mpz_bits(input, r_local_share, 128);

    signal_ag2pc::Session session(
        server_id_, 1, emp_port_base_ + 4);
    auto output = session.run(spec, input);
    if (!output.at(256))
        throw std::runtime_error("SRAuthn request mismatch between parties");
    signal_ag2pc::bits_to_mpz(output, 0, 256, out_commitment);
}

namespace
{

void append_prf_shares(std::vector<std::uint8_t>& input,
                       mpz_srcptr nonce_share,
                       mpz_srcptr r_share)
{
    signal_ag2pc::append_mpz_bits(input, nonce_share, 128);
    signal_ag2pc::append_mpz_bits(input, r_share, 128);
}

} // namespace

SignalEmpPrf::SignalEmpPrf(int server_id, int port_base)
    : server_id_(server_id),
      emp_port_base_(port_base)
{
}

SignalEmpPrf::~SignalEmpPrf() = default;

void SignalEmpPrf::generate_authn_credentials(
    mpz_srcptr nonce_share,
    mpz_srcptr r_share,
    int alice_server,
    int bob_server,
    int backup_server,
    mpz_t out_main_credential,
    mpz_t out_backup_credential_share)
{
    if (alice_server < 0 || alice_server > 2 ||
        bob_server < 0 || bob_server > 2 ||
        backup_server < 0 || backup_server > 2 ||
        alice_server == bob_server || alice_server == backup_server ||
        bob_server == backup_server)
        throw std::invalid_argument("invalid Authn server role assignment");

    const auto& spec = signal_ag2pc::circuit_spec("authn-credentials");
    signal_ag2pc::Session session(server_id_, 1, emp_port_base_);

    std::vector<std::uint8_t> input;
    append_prf_shares(input, nonce_share, r_share);
    mpz_t main_mask, backup_mask;
    mpz_inits(main_mask, backup_mask, nullptr);
    signal_ag2pc::random_mpz_bits(main_mask, 256);
    signal_ag2pc::append_mpz_bits(input, main_mask, 256);
    if (session.protocol_party() == emp::ALICE)
    {
        signal_ag2pc::random_mpz_bits(backup_mask, 256);
        signal_ag2pc::append_mpz_bits(input, backup_mask, 256);
    }
    signal_ag2pc::append_u32_bits(
        input, static_cast<std::uint32_t>(alice_server + 1));
    signal_ag2pc::append_u32_bits(
        input, static_cast<std::uint32_t>(bob_server + 1));
    signal_ag2pc::append_u32_bits(
        input, static_cast<std::uint32_t>(backup_server + 1));

    auto output = session.run(spec, input);

    mpz_t masked_credential;
    mpz_init(masked_credential);
    if (session.protocol_party() == emp::ALICE)
    {
        // Only BOB receives the circuit outputs. It forwards ALICE's masked
        // credential over the inter-server channel; without
        // ALICE's fresh mask, BOB learns nothing about that credential.
        const auto transfer = receive_masked_authn_credential();
        mpz_import(
            masked_credential, 32, -1, 1, 0, 0, transfer.data());
        if (transfer[32] != 1)
            throw std::runtime_error(
                "Authn server roles mismatch between AG2PC parties");
        mpz_add(out_main_credential, masked_credential, main_mask);
        mpz_fdiv_r_2exp(out_main_credential, out_main_credential, 256);
        mpz_set(out_backup_credential_share, backup_mask);
    }
    else
    {
        const bool roles_valid = output.at(768);
        signal_ag2pc::bits_to_mpz(
            output, 0, 256, masked_credential);
        send_masked_authn_credential(masked_credential, roles_valid);
        if (!roles_valid)
            throw std::runtime_error(
                "Authn server roles mismatch between AG2PC parties");

        signal_ag2pc::bits_to_mpz(
            output, 256, 256, masked_credential);
        mpz_add(out_main_credential, masked_credential, main_mask);
        mpz_fdiv_r_2exp(out_main_credential, out_main_credential, 256);
        signal_ag2pc::bits_to_mpz(
            output, 512, 256, out_backup_credential_share);
    }
    mpz_clears(main_mask, backup_mask, masked_credential, nullptr);
}
