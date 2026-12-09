#include "Signal/signal_ag2pc_primitives.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{

using Clock = std::chrono::steady_clock;
using Bytes = std::vector<unsigned char>;

struct MessageSize
{
    std::size_t bytes;
    const char* label;
};

constexpr std::array<MessageSize, 7> message_sizes{{
    {16, "16B"},
    {32, "32B"},
    {64, "64B"},
    {128, "128B"},
    {256, "256B"},
    {512, "512B"},
    {1024, "1KB"},
}};

int parse_int(const char* text, const char* name)
{
    if (!text)
        throw std::invalid_argument(std::string("missing ") + name);
    char* end = nullptr;
    const long value = std::strtol(text, &end, 10);
    if (*text == '\0' || !end || *end != '\0')
        throw std::invalid_argument(std::string("invalid ") + name);
    return static_cast<int>(value);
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
        throw std::invalid_argument("integer does not fit fixed byte length");
    std::copy(raw.get(), raw.get() + written, bytes.end() - written);
    return bytes;
}

void bytes_to_mpz(const Bytes& bytes, mpz_t value)
{
    mpz_import(value, bytes.size(), 1, 1, 1, 0, bytes.data());
}

Bytes clear_encrypt_cbc(mpz_srcptr message_key,
                        mpz_srcptr nonce,
                        mpz_srcptr plaintext,
                        std::size_t plaintext_bytes)
{
    const Bytes key = mpz_to_fixed_bytes(message_key, 32);
    const Bytes iv = mpz_to_fixed_bytes(nonce, 16);
    const Bytes input = mpz_to_fixed_bytes(plaintext, plaintext_bytes);
    Bytes output(input.size() + EVP_MAX_BLOCK_LENGTH, 0);

    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(
        EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!context)
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    int produced = 0;
    int final_produced = 0;
    if (EVP_EncryptInit_ex(
            context.get(), EVP_aes_256_cbc(), nullptr, key.data(), iv.data()) !=
            1 ||
        EVP_CIPHER_CTX_set_padding(context.get(), 0) != 1 ||
        EVP_EncryptUpdate(
            context.get(),
            output.data(),
            &produced,
            input.data(),
            static_cast<int>(input.size())) != 1 ||
        EVP_EncryptFinal_ex(
            context.get(), output.data() + produced, &final_produced) != 1)
        throw std::runtime_error("clear AES-256-CBC verification failed");

    output.resize(static_cast<std::size_t>(produced + final_produced));
    return output;
}

void expected_encrypt_then_mac(mpz_srcptr message_key,
                               mpz_srcptr mac_key,
                               mpz_srcptr nonce,
                               mpz_srcptr plaintext,
                               std::size_t plaintext_bytes,
                               mpz_t ciphertext,
                               mpz_t mac)
{
    const Bytes encrypted = clear_encrypt_cbc(
        message_key, nonce, plaintext, plaintext_bytes);
    const Bytes iv = mpz_to_fixed_bytes(nonce, 16);
    Bytes mac_input = iv;
    mac_input.insert(mac_input.end(), encrypted.begin(), encrypted.end());
    const Bytes key = mpz_to_fixed_bytes(mac_key, 32);

    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_length = 0;
    if (!HMAC(
            EVP_sha256(),
            key.data(),
            static_cast<int>(key.size()),
            mac_input.data(),
            mac_input.size(),
            digest.data(),
            &digest_length) ||
        digest_length < 8)
        throw std::runtime_error("clear HMAC-SHA256 verification failed");

    bytes_to_mpz(encrypted, ciphertext);
    bytes_to_mpz(Bytes(digest.begin(), digest.begin() + 8), mac);
}

double seconds_between(Clock::time_point start, Clock::time_point end)
{
    return std::chrono::duration<double>(end - start).count();
}

void set_test_shares(int party, mpz_t message_key_share, mpz_t mac_key_share)
{
    mpz_set_str(
        message_key_share,
        party == 0
            ? "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            : "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
        16);
    mpz_set_str(
        mac_key_share,
        party == 0
            ? "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
            : "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
        16);
}

void set_public_plaintext(std::size_t byte_length, mpz_t plaintext)
{
    Bytes bytes(byte_length);
    for (std::size_t i = 0; i < bytes.size(); ++i)
        bytes[i] = static_cast<unsigned char>((29 * i + 7) & 0xffU);
    bytes_to_mpz(bytes, plaintext);
}

void print_measurement(int party,
                       const MessageSize& size,
                       int run,
                       const char* phase,
                       double seconds)
{
    std::cout << "[signal-in-smpc encrypt]"
              << " party=" << party
              << " size=" << size.label
              << " bytes=" << size.bytes
              << " run=" << run
              << " phase=" << phase
              << " seconds=" << std::fixed << std::setprecision(9)
              << seconds << std::endl;
}

void run_benchmark(int party, int port, int runs)
{
    mpz_t message_key_share, mac_key_share, message_key, mac_key, nonce;
    mpz_t plaintext, ciphertext, mac, expected_ciphertext, expected_mac;
    mpz_inits(
        message_key_share,
        mac_key_share,
        message_key,
        mac_key,
        nonce,
        plaintext,
        ciphertext,
        mac,
        expected_ciphertext,
        expected_mac,
        nullptr);

    set_test_shares(party, message_key_share, mac_key_share);
    mpz_t other_message_share, other_mac_share;
    mpz_inits(other_message_share, other_mac_share, nullptr);
    set_test_shares(1 - party, other_message_share, other_mac_share);
    mpz_xor(message_key, message_key_share, other_message_share);
    mpz_xor(mac_key, mac_key_share, other_mac_share);
    mpz_set_str(nonce, "f1e1b6748e2283c78b91704a7aa98d34", 16);

    SignalEmpAES aes(party, port);
    for (const auto& size : message_sizes)
    {
        const std::size_t plaintext_bits = size.bytes * 8;
        set_public_plaintext(size.bytes, plaintext);
        expected_encrypt_then_mac(
            message_key,
            mac_key,
            nonce,
            plaintext,
            size.bytes,
            expected_ciphertext,
            expected_mac);

        for (int run = 1; run <= runs; ++run)
        {
            const auto offline_start = Clock::now();
            aes.preprocess_encrypt_cbc_then_mac_public(plaintext_bits);
            const auto offline_end = Clock::now();
            if (aes.preprocessed_encrypt_cbc_then_mac_public_count(
                    plaintext_bits) != 1)
                throw std::runtime_error(
                    "AG2PC encrypt preprocessing was not retained");

            const auto online_start = Clock::now();
            aes.encrypt_cbc_then_mac_public_sized(
                message_key_share,
                mac_key_share,
                nonce,
                plaintext,
                plaintext_bits,
                ciphertext,
                mac);
            const auto online_end = Clock::now();
            if (aes.preprocessed_encrypt_cbc_then_mac_public_count(
                    plaintext_bits) != 0)
                throw std::runtime_error(
                    "AG2PC encrypt preprocessing was not consumed");
            if (mpz_cmp(ciphertext, expected_ciphertext) != 0 ||
                mpz_cmp(mac, expected_mac) != 0)
                throw std::runtime_error(
                    std::string("Signal-in-SMPC encrypt verification failed for ") +
                    size.label);

            const double offline = seconds_between(offline_start, offline_end);
            const double online = seconds_between(online_start, online_end);
            print_measurement(party, size, run, "offline", offline);
            print_measurement(party, size, run, "online", online);
            print_measurement(party, size, run, "total", offline + online);
            std::cout << "[signal-in-smpc encrypt]"
                      << " party=" << party
                      << " size=" << size.label
                      << " bytes=" << size.bytes
                      << " run=" << run
                      << " verification=ok" << std::endl;
        }
    }

    mpz_clears(other_message_share, other_mac_share, nullptr);
    mpz_clears(
        message_key_share,
        mac_key_share,
        message_key,
        mac_key,
        nonce,
        plaintext,
        ciphertext,
        mac,
        expected_ciphertext,
        expected_mac,
        nullptr);
}

} // namespace

int main(int argc, const char** argv)
{
    try
    {
        if (argc != 4)
            throw std::invalid_argument(
                std::string("usage: ") + argv[0] +
                " <party:0|1> <port-base> <runs>");
        const int party = parse_int(argv[1], "party");
        const int port = parse_int(argv[2], "port-base");
        const int runs = parse_int(argv[3], "runs");
        if (party != 0 && party != 1)
            throw std::invalid_argument("party must be 0 or 1");
        if (port <= 0 || runs <= 0)
            throw std::invalid_argument("port-base and runs must be positive");
        run_benchmark(party, port, runs);
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "signal encrypt benchmark: " << error.what() << std::endl;
        return 1;
    }
}
