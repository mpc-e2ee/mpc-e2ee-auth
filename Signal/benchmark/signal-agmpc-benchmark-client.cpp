#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <gmp.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace
{

using Bytes = std::vector<unsigned char>;
constexpr int parties = 3;
constexpr int client_port_offset = 70;

struct BigNum
{
    mpz_t value;
    BigNum() { mpz_init(value); }
    ~BigNum() { mpz_clear(value); }
    BigNum(const BigNum&) = delete;
    BigNum& operator=(const BigNum&) = delete;
};

struct Socket
{
    int fd = -1;
    Socket() = default;
    explicit Socket(int value) : fd(value) {}
    ~Socket() { if (fd >= 0) ::close(fd); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept : fd(other.fd) { other.fd = -1; }
    Socket& operator=(Socket&& other) noexcept
    {
        if (this != &other)
        {
            if (fd >= 0)
                ::close(fd);
            fd = other.fd;
            other.fd = -1;
        }
        return *this;
    }
};

int parse_port(const char* text)
{
    if (!text)
        throw std::invalid_argument("missing port");
    char* end = nullptr;
    const long value = std::strtol(text, &end, 10);
    if (*text == '\0' || !end || *end != '\0' || value <= 0 || value > 65535)
        throw std::invalid_argument("invalid port");
    return static_cast<int>(value);
}

void send_all(int fd, const Bytes& bytes)
{
    std::size_t offset = 0;
    while (offset < bytes.size())
    {
        const ssize_t sent = ::send(
            fd, bytes.data() + offset, bytes.size() - offset, MSG_NOSIGNAL);
        if (sent <= 0)
            throw std::runtime_error("failed to send server message");
        offset += static_cast<std::size_t>(sent);
    }
}

Bytes receive_exact(int fd, std::size_t length)
{
    Bytes bytes(length, 0);
    std::size_t offset = 0;
    while (offset < length)
    {
        const ssize_t received =
            ::recv(fd, bytes.data() + offset, length - offset, 0);
        if (received <= 0)
            throw std::runtime_error("failed to receive server message");
        offset += static_cast<std::size_t>(received);
    }
    return bytes;
}

Socket connect_to_server(int port)
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1)
        throw std::runtime_error("failed to encode localhost address");

    for (int attempt = 0; attempt < 400; ++attempt)
    {
        Socket socket(::socket(AF_INET, SOCK_STREAM, 0));
        if (socket.fd < 0)
            throw std::runtime_error("failed to create client socket");
        if (::connect(
                socket.fd,
                reinterpret_cast<const sockaddr*>(&address),
                sizeof(address)) == 0)
            return socket;
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    throw std::runtime_error("timed out connecting to AGMPC server");
}

Bytes mpz_to_fixed_bytes(mpz_srcptr value, std::size_t length)
{
    Bytes bytes(length, 0);
    std::size_t written = 0;
    std::unique_ptr<unsigned char, decltype(&std::free)> raw(
        static_cast<unsigned char*>(
            mpz_export(nullptr, &written, 1, 1, 1, 0, value)),
        &std::free);
    if (!raw || written == 0)
        return bytes;
    if (written > length)
        throw std::invalid_argument("integer exceeds fixed byte length");
    std::copy(raw.get(), raw.get() + written, bytes.end() - written);
    return bytes;
}

void bytes_to_mpz(const Bytes& bytes, mpz_t output)
{
    mpz_import(output, bytes.size(), 1, 1, 1, 0, bytes.data());
}


using EdwardsPoint = std::array<unsigned char, crypto_core_ed25519_BYTES>;
using EdwardsScalar = std::array<unsigned char, crypto_core_ed25519_SCALARBYTES>;

EdwardsScalar benchmark_scalar(unsigned long value)
{
    EdwardsScalar scalar{};
    for (std::size_t i = 0; i < sizeof(value) && i < scalar.size(); ++i)
        scalar[i] = static_cast<unsigned char>((value >> (8 * i)) & 0xffUL);
    return scalar;
}

EdwardsPoint edwards_public_key(const EdwardsScalar& scalar)
{
    EdwardsPoint point{};
    if (crypto_scalarmult_ed25519_base_noclamp(point.data(), scalar.data()) != 0)
        throw std::runtime_error("Edwards25519 base-point multiplication failed");
    return point;
}

EdwardsPoint decode_wire_point(const Bytes& packet, std::size_t offset)
{
    if (offset + crypto_core_ed25519_BYTES > packet.size())
        throw std::runtime_error("truncated Edwards25519 public-key packet");
    EdwardsPoint point{};
    std::copy(packet.begin() + offset,
              packet.begin() + offset + crypto_core_ed25519_BYTES,
              point.begin());
    if (crypto_core_ed25519_is_valid_point(point.data()) != 1)
        throw std::runtime_error("invalid Edwards25519 public point from server");
    return point;
}

void append_wire_point(Bytes& packet, const EdwardsPoint& point)
{
    packet.insert(packet.end(), point.begin(), point.end());
}

void edwards_dh_to_u(
    mpz_t output,
    const EdwardsPoint& peer_public,
    const EdwardsScalar& private_scalar)
{
    EdwardsPoint shared{};
    if (crypto_scalarmult_ed25519_noclamp(
            shared.data(), private_scalar.data(), peer_public.data()) != 0)
        throw std::runtime_error("Edwards25519 DH multiplication failed");

    // Edwards compressed encoding stores y little-endian in the low 255 bits.
    std::array<unsigned char, 32> y_bytes = shared;
    y_bytes[31] &= 0x7f;

    mpz_t p, y, numerator, denominator, inverse;
    mpz_inits(p, y, numerator, denominator, inverse, NULL);
    mpz_set_str(
        p,
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
        16);
    mpz_import(y, y_bytes.size(), -1, 1, 0, 0, y_bytes.data());
    mpz_mod(y, y, p);

    mpz_add_ui(numerator, y, 1);
    mpz_mod(numerator, numerator, p);
    mpz_ui_sub(denominator, 1, y);
    mpz_mod(denominator, denominator, p);
    if (mpz_sgn(denominator) == 0)
    {
        mpz_clears(p, y, numerator, denominator, inverse, NULL);
        throw std::runtime_error("Edwards-to-Montgomery conversion denominator is zero");
    }
    if (mpz_invert(inverse, denominator, p) == 0)
    {
        mpz_clears(p, y, numerator, denominator, inverse, NULL);
        throw std::runtime_error("Edwards-to-Montgomery inversion failed");
    }
    mpz_mul(output, numerator, inverse);
    mpz_mod(output, output, p);
    mpz_clears(p, y, numerator, denominator, inverse, NULL);
}

Bytes hmac_sha256(const Bytes& key, const Bytes& message)
{
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    if (!HMAC(
            EVP_sha256(), key.data(), static_cast<int>(key.size()),
            message.data(), message.size(), digest.data(), &length))
        throw std::runtime_error("HMAC-SHA256 failed");
    return Bytes(digest.begin(), digest.begin() + length);
}

Bytes hkdf_expand(const Bytes& prk, std::size_t output_length)
{
    Bytes output;
    Bytes previous;
    for (unsigned int counter = 1; output.size() < output_length; ++counter)
    {
        if (counter > 255)
            throw std::runtime_error("HKDF output is too long");
        Bytes message = previous;
        message.push_back(static_cast<unsigned char>(counter));
        previous = hmac_sha256(prk, message);
        output.insert(output.end(), previous.begin(), previous.end());
    }
    output.resize(output_length);
    return output;
}

Bytes hkdf_zero_salt(const Bytes& input, std::size_t output_length)
{
    return hkdf_expand(hmac_sha256(Bytes(32, 0), input), output_length);
}

std::pair<Bytes, Bytes> derive_message_keys(
    const std::array<BigNum, 5>& inputs)
{
    Bytes initial_ikm;
    for (int i = 0; i < 4; ++i)
    {
        Bytes word = mpz_to_fixed_bytes(inputs[i].value, 32);
        initial_ikm.insert(initial_ikm.end(), word.begin(), word.end());
    }
    const Bytes initial_rk = hkdf_zero_salt(initial_ikm, 32);
    Bytes ratchet_ikm = mpz_to_fixed_bytes(inputs[4].value, 32);
    ratchet_ikm.insert(
        ratchet_ikm.end(), initial_rk.begin(), initial_rk.end());
    const Bytes ratchet = hkdf_zero_salt(ratchet_ikm, 64);
    const Bytes ck(ratchet.begin() + 32, ratchet.end());
    const Bytes tmp = hmac_sha256(ck, Bytes{0x01});
    const Bytes expanded = hkdf_zero_salt(tmp, 64);
    return {
        Bytes(expanded.begin(), expanded.begin() + 32),
        Bytes(expanded.begin() + 32, expanded.end())};
}

Bytes decrypt_cbc(const Bytes& key, const Bytes& iv, const Bytes& ciphertext)
{
    Bytes plaintext(ciphertext.size() + EVP_MAX_BLOCK_LENGTH, 0);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(
        EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!context)
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    int produced = 0;
    int final_produced = 0;
    if (EVP_DecryptInit_ex(
            context.get(), EVP_aes_256_cbc(), nullptr,
            key.data(), iv.data()) != 1 ||
        EVP_CIPHER_CTX_set_padding(context.get(), 0) != 1 ||
        EVP_DecryptUpdate(
            context.get(), plaintext.data(), &produced,
            ciphertext.data(), static_cast<int>(ciphertext.size())) != 1 ||
        EVP_DecryptFinal_ex(
            context.get(), plaintext.data() + produced,
            &final_produced) != 1)
        throw std::runtime_error("AES-256-CBC decryption failed");
    plaintext.resize(static_cast<std::size_t>(produced + final_produced));
    return plaintext;
}

void make_additive_shares(
    mpz_srcptr secret,
    std::array<BigNum, parties>& shares)
{
    BigNum prime;
    mpz_set_str(
        prime.value,
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
        16);

    // Three-party additive sharing: sample two uniform field elements and
    // let the third share close the sum to the secret.
    Bytes random(64, 0);
    if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1)
        throw std::runtime_error("RAND_bytes failed");
    bytes_to_mpz(Bytes(random.begin(), random.begin() + 32), shares[0].value);
    bytes_to_mpz(Bytes(random.begin() + 32, random.end()), shares[1].value);
    mpz_mod(shares[0].value, shares[0].value, prime.value);
    mpz_mod(shares[1].value, shares[1].value, prime.value);

    mpz_sub(shares[2].value, secret, shares[0].value);
    mpz_sub(shares[2].value, shares[2].value, shares[1].value);
    mpz_mod(shares[2].value, shares[2].value, prime.value);
}

Bytes compute_auth_prf(const Bytes& nonce, const Bytes& r, int server_id)
{
    Bytes key(32, 0);
    std::copy(r.begin(), r.end(), key.end() - r.size());
    Bytes message = nonce;
    const unsigned int protocol_index = static_cast<unsigned int>(server_id + 1);
    message.push_back(static_cast<unsigned char>((protocol_index >> 24) & 0xff));
    message.push_back(static_cast<unsigned char>((protocol_index >> 16) & 0xff));
    message.push_back(static_cast<unsigned char>((protocol_index >> 8) & 0xff));
    message.push_back(static_cast<unsigned char>(protocol_index & 0xff));
    return hmac_sha256(key, message);
}

void run_client(int port)
{
    if (sodium_init() < 0)
        throw std::runtime_error("libsodium initialization failed");

    // The independent client process owns all client private scalars. They are
    // fixed only to make this benchmark reproducible; no server process sees them.
    const EdwardsScalar client_ik = benchmark_scalar(0x21);
    const EdwardsScalar client_prek = benchmark_scalar(0x31);
    const EdwardsScalar client_eprek = benchmark_scalar(0x41);

    const EdwardsPoint client_ipk = edwards_public_key(client_ik);
    const EdwardsPoint client_prepk = edwards_public_key(client_prek);
    const EdwardsPoint client_eprepk = edwards_public_key(client_eprek);

    std::array<Socket, parties> servers;
    for (int i = 0; i < parties; ++i)
        servers[i] = connect_to_server(port + client_port_offset + i);

    Bytes sid(16, 0);
    if (RAND_bytes(sid.data(), static_cast<int>(sid.size())) != 1)
        throw std::runtime_error("RAND_bytes failed for sid");
    const Bytes id(16, 0xaa);

    // Client -> every server: public points required by the unchanged server
    // Pi^ECTF computation. No client secret scalar crosses the process boundary.
    Bytes client_public_packet;
    client_public_packet.reserve(3 * crypto_core_ed25519_BYTES);
    append_wire_point(client_public_packet, client_ipk);
    append_wire_point(client_public_packet, client_prepk);
    append_wire_point(client_public_packet, client_eprepk);
    for (int i = 0; i < parties; ++i)
        send_all(servers[i].fd, client_public_packet);

    // Server 0 -> client: public server points needed to compute the client's
    // side of the five Signal session DH values.
    const Bytes server_public_packet = receive_exact(
        servers[0].fd, 3 * crypto_core_ed25519_BYTES);
    const EdwardsPoint server_ipk = decode_wire_point(server_public_packet, 0);
    const EdwardsPoint server_epk = decode_wire_point(
        server_public_packet, crypto_core_ed25519_BYTES);
    const EdwardsPoint server_rchpk = decode_wire_point(
        server_public_packet, 2 * crypto_core_ed25519_BYTES);

    std::array<BigNum, 5> session_inputs;
    edwards_dh_to_u(session_inputs[0].value, server_ipk, client_prek);
    edwards_dh_to_u(session_inputs[1].value, server_epk, client_ik);
    edwards_dh_to_u(session_inputs[2].value, server_epk, client_prek);
    edwards_dh_to_u(session_inputs[3].value, server_epk, client_eprek);
    edwards_dh_to_u(session_inputs[4].value, server_rchpk, client_prek);

    // Client nonce is generated in the client process and only additive shares
    // are sent to the three server processes.
    Bytes nonce(16, 0);
    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1)
        throw std::runtime_error("RAND_bytes failed");
    BigNum nonce_value;
    bytes_to_mpz(nonce, nonce_value.value);
    std::array<BigNum, parties> nonce_shares;
    make_additive_shares(nonce_value.value, nonce_shares);
    for (int i = 0; i < parties; ++i)
    {
        send_all(servers[i].fd, sid);
        send_all(servers[i].fd, id);
        send_all(servers[i].fd, mpz_to_fixed_bytes(nonce_shares[i].value, 32));
    }

    // Server 0 returns encrypted sid || id || nonce_c || r. The client derives the same
    // message keys from its locally computed DH values, verifies, and decrypts.
    const Bytes packet = receive_exact(servers[0].fd, 88);
    const Bytes iv(packet.begin(), packet.begin() + 16);
    const Bytes ciphertext(packet.begin() + 16, packet.begin() + 80);
    const Bytes received_mac(packet.begin() + 80, packet.end());
    const auto keys = derive_message_keys(session_inputs);
    Bytes mac_input = iv;
    mac_input.insert(mac_input.end(), ciphertext.begin(), ciphertext.end());
    const Bytes full_mac = hmac_sha256(keys.second, mac_input);
    if (CRYPTO_memcmp(
            received_mac.data(), full_mac.data(), received_mac.size()) != 0)
        throw std::runtime_error("server authentication message MAC failed");

    const Bytes plaintext = decrypt_cbc(keys.first, iv, ciphertext);
    if (plaintext.size() != 64)
        throw std::runtime_error("unexpected authentication plaintext size");
    const Bytes recovered_sid(plaintext.begin(), plaintext.begin() + 16);
    const Bytes recovered_id(plaintext.begin() + 16, plaintext.begin() + 32);
    const Bytes recovered_nonce(plaintext.begin() + 32, plaintext.begin() + 48);
    const Bytes r(plaintext.begin() + 48, plaintext.end());
    if (CRYPTO_memcmp(sid.data(), recovered_sid.data(), sid.size()) != 0)
        throw std::runtime_error("authentication sid does not match client sid");
    if (CRYPTO_memcmp(id.data(), recovered_id.data(), id.size()) != 0)
        throw std::runtime_error("authentication identity does not match client identity");
    if (CRYPTO_memcmp(nonce.data(), recovered_nonce.data(), nonce.size()) != 0)
        throw std::runtime_error("authentication nonce does not match client nonce");

    // Client -> each server: the credential intended for that server.
    for (int i = 0; i < parties; ++i)
        send_all(servers[i].fd, compute_auth_prf(recovered_nonce, r, i));

    std::cout << "[client] exchanged Edwards public keys with server processes\n";
    std::cout << "[client] computed five session DH values locally\n";
    std::cout << "[client] decrypted sid || id || nonce_c || r and verified MAC\n";
    std::cout << "[client] sent three Authn credentials\n";
    std::cout << "client Authn verification ok\n" << std::flush;
}

} // namespace

int main(int argc, const char** argv)
{
    try
    {
        std::signal(SIGPIPE, SIG_IGN);
        if (argc != 2)
            throw std::invalid_argument(
                std::string("usage: ") + argv[0] + " <AGMPC base port>");
        run_client(parse_port(argv[1]));
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "signal AGMPC benchmark client: "
                  << error.what() << std::endl;
        return 1;
    }
}
