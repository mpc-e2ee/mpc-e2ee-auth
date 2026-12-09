#ifndef ECDSA_SIGNAL_UTILS_HPP
#define ECDSA_SIGNAL_UTILS_HPP

#define SIGNAL_USE_EMP_HKDF

// #define SIGNAL_DEBUG_MODE
#define SIGNAL_TIMER_MODE

#include <algorithm>
#include <array>
#include <cassert>
#include <cctype>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>
#include <openssl/rand.h>
#include <cstring>
#include <gmp.h>
#include <sodium.h>
#include <openssl/sha.h>
#include <openssl/evp.h>

#include "Signal/Ed25519Element.h"
#include "GC/CcdPrep.hpp"
#include "GC/Secret.hpp"
#include "GC/TinierSecret.h"
#include "GC/TinierSharePrep.hpp"
#include "GC/TinyMC.h"
#include "GC/TinyPrep.hpp"
#include "GC/VectorInput.h"
#include "GC/VectorProtocol.hpp"
#include "Machines/maximal.hpp"
#include "Math/gfp.h"
#include "Networking/CryptoPlayer.h"
#include "Networking/Server.h"
#include "Processor/BaseMachine.h"
#include "Processor/Data_Files.hpp"
#include "Processor/Input.hpp"
#include "Processor/Processor.hpp"
#include "Protocols/Beaver.hpp"
#include "Protocols/Hemi.hpp"
#include "Protocols/MAC_Check.hpp"
#include "Protocols/MascotPrep.hpp"
#include "Protocols/SPDZ.h"
#include "Protocols/SemiShare.h"
#include "Protocols/Share.hpp"
#include "Protocols/fake-stuff.hpp"
#include "Tools/ezOptionParser.h"
#include "Tools/octetStream.h"

using namespace std;
using Bytes = std::vector<unsigned char>;

const int SIGNAL_PORT_BASE = 16000;
const int SIGNAL_EMP_HKDF_PORT = SIGNAL_PORT_BASE + 100;
const int SIGNAL_EMP_AES_PORT = SIGNAL_PORT_BASE + 200;
const int SIGNAL_EMP_COMMIT_PORT = SIGNAL_PORT_BASE + 300;
const int SIGNAL_EMP_PRF_PORT = SIGNAL_PORT_BASE + 400;
const int SIGNAL_EXTERNAL_CLIENT_BASE_PORT = 17000;
const int SIGNAL_SIGN_CLIENT_BASE_PORT = 18000;
const int SIGNAL_AUTHN_BACKUP_BASE_PORT = SIGNAL_SIGN_CLIENT_BASE_PORT + 100;

// The current authentication flow consumes a single one-time prekey.
const int NUM_PREP_KEYS = 1;

typedef Ed25519Element ECElement;

// Scalar-field secret sharing.
typedef Share<ECElement::Scalar> pShare;
typedef typename pShare::bit_type bit_share_type;

// Coordinate-field secret sharing.
typedef Share<ECElement::Coordinate> cpShare;
typedef typename cpShare::bit_type cbit_share_type;

// Curve-point secret sharing.
typedef Share<ECElement> cShare;


inline void generate_random_scalar(ECElement::Scalar& scalar);
inline void pack_mpz(mpz_t& z, octetStream& os);
inline void unpack_mpz(mpz_t& z, octetStream& os);

class MontgomeryPoint
{
public:
    ECElement::Coordinate u;

    MontgomeryPoint() : u(0) {}
    explicit MontgomeryPoint(const ECElement::Coordinate& value) : u(value) {}
    explicit MontgomeryPoint(const ECElement& point) : u(point.montgomery_u()) {}

    static MontgomeryPoint from_edwards(const ECElement& point)
    {
        return MontgomeryPoint(point);
    }

    ECElement to_edwards(bool sign_bit = false) const
    {
        return ECElement::from_montgomery_u(u, sign_bit);
    }

    void pack(octetStream& os) const
    {
        u.pack(os);
    }

    void unpack(octetStream& os)
    {
        u.unpack(os);
    }

    bool operator==(const MontgomeryPoint& other) const
    {
        return u == other.u;
    }

    bool operator!=(const MontgomeryPoint& other) const
    {
        return !(*this == other);
    }
};

class SignalMessage
{
public:
    MontgomeryPoint rchpk;
    mpz_t nonce;
    mpz_t ciphertext;
    mpz_t mac;
    size_t ciphertext_size;

    SignalMessage() : ciphertext_size(0)
    {
        mpz_inits(nonce, ciphertext, mac, NULL);
    }

    ~SignalMessage()
    {
        mpz_clears(nonce, ciphertext, mac, NULL);
    }

    SignalMessage(const SignalMessage&) = delete;
    SignalMessage& operator=(const SignalMessage&) = delete;

    void pack(octetStream& os)
    {
        rchpk.pack(os);
        pack_mpz(nonce, os);
        pack_mpz(ciphertext, os);
        pack_mpz(mac, os);
        os.store_int(ciphertext_size, 4);
    }

    void unpack(octetStream& os)
    {
        rchpk.unpack(os);
        unpack_mpz(nonce, os);
        unpack_mpz(ciphertext, os);
        unpack_mpz(mac, os);
        ciphertext_size = os.get_int(4);
        if (ciphertext_size == 0 || ciphertext_size % 16 != 0 ||
                ciphertext_size > 1024 * 1024)
            throw std::runtime_error("invalid Signal CBC ciphertext size");
    }
};

class ECSignature
{
public:
    ECElement R;
    ECElement::Scalar s;
    bool public_key_sign_bit = false;

    bool sign_bit() const
    {
        return public_key_sign_bit;
    }

    void pack(octetStream& os) const
    {
        R.pack(os);
        octetStream s_os;
        s.pack(s_os);
        if (s_os.get_length() == 0)
            throw std::runtime_error("empty scalar in signature");
        s_os.get_data()[s_os.get_length() - 1] &= 0x7f;
        if (public_key_sign_bit)
            s_os.get_data()[s_os.get_length() - 1] |= 0x80;
        os.append(s_os.get_data(), s_os.get_length());
    }

    void unpack(octetStream& os)
    {
        R.unpack(os);
        octetStream s_os;
        s_os.append(os.consume(ECElement::Scalar::size()), ECElement::Scalar::size());
        public_key_sign_bit = (s_os.get_data()[s_os.get_length() - 1] & 0x80) != 0;
        s_os.get_data()[s_os.get_length() - 1] &= 0x7f;
        s_os.reset_read_head();
        s.unpack(s_os);
    }
};

class SignalInitialPublicKeys
{
public:
    ECElement ipk; 
    ECElement prepk; 
    ECSignature prepk_sig;
    vector<ECElement> eprepks; 
    MontgomeryPoint ipk_mont;
    MontgomeryPoint prepk_mont;
    vector<MontgomeryPoint> eprepks_mont;

    void refresh_montgomery_from_edwards()
    {
        ipk_mont = MontgomeryPoint::from_edwards(ipk);
        prepk_mont = MontgomeryPoint::from_edwards(prepk);
        eprepks_mont.resize(eprepks.size());
        for (size_t i = 0; i < eprepks.size(); ++i)
            eprepks_mont[i] = MontgomeryPoint::from_edwards(eprepks[i]);
    }

    void pack(octetStream& os)
    {
        refresh_montgomery_from_edwards();
        ipk_mont.pack(os);
        prepk_mont.pack(os);
        prepk_sig.pack(os);
        eprepks_mont[0].pack(os);
    }

    void unpack(octetStream& os)
    {
        ipk_mont.unpack(os);
        prepk_mont.unpack(os);
        prepk_sig.unpack(os);
        eprepks_mont.resize(1);
        eprepks_mont[0].unpack(os);
    }
};

class SignalInitialPrivateKeys
{
public:
    pShare ik;
    pShare prek;
    vector<pShare> epreks;
};

class SignalTimer
{
private:
    using Clock = std::chrono::steady_clock;

    Clock::time_point start_time{};
    double total_time{};
    bool running{false};

    double current_interval_seconds() const
    {
        return std::chrono::duration<double>(
            Clock::now() - start_time).count();
    }

public:
    SignalTimer()
    {
        start();
    }

    void start()
    {
        total_time = 0;
        start_time = Clock::now();
        running = true;
    }

    void restart()
    {
        start_time = Clock::now();
        running = true;
    }

    void stop()
    {
        if (running)
        {
            total_time += current_interval_seconds();
            running = false;
        }
    }

    double elapsed_seconds()
    {
        if (running)
        {
            return total_time + current_interval_seconds();
        }

        return total_time;
    }

    void print(std::string name)
    {
        std::cout << "# " << name << " time: "
                  << elapsed_seconds()
                  << " seconds" << std::endl;
    }

    void stop_and_print(std::string name)
    {
        stop();
        print(name);
    }
};

inline void add_ecdsa_flags(ez::ezOptionParser& opt)
{
    opt.add("", 0, 0, 0, "Use SimpleOT instead of OT extension", "-S", "--simple-ot");
    opt.add("", 0, 0, 0, "Don't check correlation in OT extension", "-U", "--unchecked-correlation");
    opt.add("", 0, 0, 0, "Fewer rounds for authentication", "-A", "--auth-fewer-rounds");
    opt.add("", 0, 0, 0, "Use Fiat-Shamir for amplification", "-H", "--fiat-shamir");
    opt.add("", 0, 0, 0, "Skip sacrifice", "-E", "--embrace-life");
    opt.add("", 0, 0, 0, "No MACs", "-M", "--no-macs");
}

Bytes mpz_to_fixed_bytes(const mpz_t src, size_t len)
{
    Bytes bytes(len, 0);
    size_t written = 0;
    unsigned char* raw = static_cast<unsigned char*>(
        mpz_export(nullptr, &written, 1, 1, 1, 0, src));

    if (written == 0 || raw == nullptr)
        return bytes;

    if (written >= len)
        memcpy(bytes.data(), raw + (written - len), len);
    else
        memcpy(bytes.data() + (len - written), raw, written);

    free(raw);

    return bytes;
}

void bytes_to_mpz(const Bytes& bytes, mpz_t out)
{
    mpz_import(out, bytes.size(), 1, 1, 1, 0, bytes.data());
}

inline void sha256_mpz(const mpz_t& input, mpz_t& output)
{
    size_t written = 0;
    unsigned char* data = reinterpret_cast<unsigned char*>(
        mpz_export(nullptr, &written, 1, 1, 1, 0, input));

    std::array<unsigned char, crypto_hash_sha256_BYTES> digest{};
    crypto_hash_sha256(digest.data(), data, written);

    free(data);
    mpz_import(output, digest.size(), 1, 1, 1, 0, digest.data());
}

inline std::array<unsigned char, crypto_auth_hmacsha256_BYTES> hmac_sha256_bytes(
    const unsigned char* key, size_t key_len,
    const unsigned char* msg, size_t msg_len)
{
    std::array<unsigned char, crypto_auth_hmacsha256_BYTES> mac{};
    crypto_auth_hmacsha256_state state;
    crypto_auth_hmacsha256_init(&state, key, key_len);
    crypto_auth_hmacsha256_update(&state, msg, msg_len);
    crypto_auth_hmacsha256_final(&state, mac.data());
    return mac;
}

inline Bytes hkdf_expand_bytes(const unsigned char* prk, size_t prk_len, size_t out_len)
{
    Bytes okm;
    Bytes t;

    for (unsigned char counter = 1; okm.size() < out_len; ++counter)
    {
        Bytes msg = t;
        msg.push_back(counter);

        auto block = hmac_sha256_bytes(prk, prk_len, msg.data(), msg.size());
        t.assign(block.begin(), block.end());
        okm.insert(okm.end(), block.begin(), block.end());
    }

    okm.resize(out_len);
    return okm;
}

inline Bytes aes256_ecb_encrypt_block(const Bytes& key, const Bytes& plaintext)
{
    Bytes ciphertext(16, 0);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    int out_len1 = 0;
    int out_len2 = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key.data(), NULL) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EVP_EncryptInit_ex failed");
    }

    EVP_CIPHER_CTX_set_padding(ctx, 0);

    if (EVP_EncryptUpdate(ctx, ciphertext.data(), &out_len1, plaintext.data(), 16) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EVP_EncryptUpdate failed");
    }

    if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + out_len1, &out_len2) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EVP_EncryptFinal_ex failed");
    }

    EVP_CIPHER_CTX_free(ctx);
    ciphertext.resize(out_len1 + out_len2);
    return ciphertext;
}

inline void hkdf_r(const mpz_t& ikm_in, const mpz_t& salt_in, mpz_t& out1, mpz_t& out2)
{
    auto ikm = mpz_to_fixed_bytes(ikm_in, 32);
    auto salt = mpz_to_fixed_bytes(salt_in, 32);

    auto prk = hmac_sha256_bytes(salt.data(), salt.size(), ikm.data(), ikm.size());
    auto okm = hkdf_expand_bytes(prk.data(), prk.size(), 64);

    Bytes first(okm.begin(), okm.begin() + 32);
    Bytes second(okm.begin() + 32, okm.begin() + 64);

    bytes_to_mpz(first, out1);
    bytes_to_mpz(second, out2);
}

inline void hkdf_r_init_phase(const mpz_t& ms1_in, const mpz_t& ms2_in,
                       const mpz_t& ms3_in, const mpz_t& ms4_in,
                       mpz_t& out1, mpz_t& out2)
{
    Bytes ms1 = mpz_to_fixed_bytes(ms1_in, 32);
    Bytes ms2 = mpz_to_fixed_bytes(ms2_in, 32);
    Bytes ms3 = mpz_to_fixed_bytes(ms3_in, 32);
    Bytes ms4 = mpz_to_fixed_bytes(ms4_in, 32);

    Bytes ikm;
    ikm.insert(ikm.end(), ms1.begin(), ms1.end());
    ikm.insert(ikm.end(), ms2.begin(), ms2.end());
    ikm.insert(ikm.end(), ms3.begin(), ms3.end());
    ikm.insert(ikm.end(), ms4.begin(), ms4.end());

    const std::array<unsigned char, 32> zero_salt{};
    auto prk = hmac_sha256_bytes(zero_salt.data(), zero_salt.size(),
                                 ikm.data(), ikm.size());
    auto okm = hkdf_expand_bytes(prk.data(), prk.size(), 64);

    Bytes first(okm.begin(), okm.begin() + 32);
    Bytes second(okm.begin() + 32, okm.begin() + 64);

    bytes_to_mpz(first, out1);
    bytes_to_mpz(second, out2);
}

inline void hkdf_r_init_phase_2(
    const mpz_t& ms1_in, const mpz_t& ms2_in,
    mpz_t& out1, mpz_t& out2)
{
    Bytes ms1 = mpz_to_fixed_bytes(ms1_in, 32);
    Bytes ms2 = mpz_to_fixed_bytes(ms2_in, 32);

    Bytes ikm;
    ikm.insert(ikm.end(), ms1.begin(), ms1.end());
    ikm.insert(ikm.end(), ms2.begin(), ms2.end());

    const std::array<unsigned char, 32> zero_salt{};
    auto prk = hmac_sha256_bytes(zero_salt.data(), zero_salt.size(),
                                 ikm.data(), ikm.size());
    auto okm = hkdf_expand_bytes(prk.data(), prk.size(), 64);

    Bytes first(okm.begin(), okm.begin() + 32);
    Bytes second(okm.begin() + 32, okm.begin() + 64);

    bytes_to_mpz(first, out1);
    bytes_to_mpz(second, out2);
}

inline void hkdf_m(const mpz_t& ck, mpz_t& out1, mpz_t& out2, mpz_t& out3)
{
    auto ck_bytes = mpz_to_fixed_bytes(ck, 32);

    const unsigned char msg_one[1] = {0x01};
    const unsigned char msg_zero[1] = {0x00};
    const std::array<unsigned char, 32> zero_salt{};

    auto tmp = hmac_sha256_bytes(ck_bytes.data(), ck_bytes.size(), msg_one, 1);
    auto prk = hmac_sha256_bytes(zero_salt.data(), zero_salt.size(), tmp.data(), tmp.size());
    auto expanded = hkdf_expand_bytes(prk.data(), prk.size(), 64);
    auto ck_1 = hmac_sha256_bytes(ck_bytes.data(), ck_bytes.size(), msg_zero, 1);

    Bytes cipher_key_bytes(expanded.begin(), expanded.begin() + 32);
    Bytes mac_key_bytes(expanded.begin() + 32, expanded.end());
    Bytes ck1_bytes(ck_1.begin(), ck_1.end());
    bytes_to_mpz(ck1_bytes, out1);
    bytes_to_mpz(cipher_key_bytes, out2);
    bytes_to_mpz(mac_key_bytes, out3);
}

inline void encrypt(const mpz_t& message_key, const mpz_t& mac_key,
             const mpz_t& plaintext, mpz_t& ciphertext_out, mpz_t& mac_out)
{
    auto key_bytes = mpz_to_fixed_bytes(message_key, 32);
    auto mac_key_bytes = mpz_to_fixed_bytes(mac_key, 32);
    auto pt_bytes = mpz_to_fixed_bytes(plaintext, 16);

    auto ct_bytes = aes256_ecb_encrypt_block(key_bytes, pt_bytes);
    auto full_mac = hmac_sha256_bytes(mac_key_bytes.data(), mac_key_bytes.size(),
                                      ct_bytes.data(), ct_bytes.size());

    bytes_to_mpz(ct_bytes, ciphertext_out);

    Bytes mac_prefix(full_mac.begin(), full_mac.begin() + 8);
    bytes_to_mpz(mac_prefix, mac_out);
}

inline Bytes aes256_cbc_crypt(const Bytes& key, const Bytes& iv,
                              const Bytes& input, bool encrypt)
{
    if (key.size() != 32 || iv.size() != 16 || input.empty() ||
            input.size() % 16 != 0)
        throw std::invalid_argument("AES-256-CBC requires a 32-byte key, "
                                    "16-byte IV, and whole non-empty blocks");

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    Bytes output(input.size() + 16);
    int produced = 0;
    int final_produced = 0;
    int ok = encrypt
        ? EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key.data(), iv.data())
        : EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key.data(), iv.data());
    if (ok == 1)
        ok = EVP_CIPHER_CTX_set_padding(ctx, 0);
    if (ok == 1)
        ok = encrypt
            ? EVP_EncryptUpdate(ctx, output.data(), &produced,
                                input.data(), static_cast<int>(input.size()))
            : EVP_DecryptUpdate(ctx, output.data(), &produced,
                                input.data(), static_cast<int>(input.size()));
    if (ok == 1)
        ok = encrypt
            ? EVP_EncryptFinal_ex(ctx, output.data() + produced, &final_produced)
            : EVP_DecryptFinal_ex(ctx, output.data() + produced, &final_produced);

    EVP_CIPHER_CTX_free(ctx);
    if (ok != 1)
        throw std::runtime_error(encrypt
            ? "AES-256-CBC encryption failed"
            : "AES-256-CBC decryption failed");

    output.resize(static_cast<size_t>(produced + final_produced));
    return output;
}

inline void encrypt_cbc_then_mac(const mpz_t& message_key,
                                 const mpz_t& mac_key,
                                 const mpz_t& iv,
                                 const mpz_t& plaintext,
                                 size_t plaintext_size,
                                 mpz_t& ciphertext_out,
                                 mpz_t& mac_out)
{
    auto key_bytes = mpz_to_fixed_bytes(message_key, 32);
    auto mac_key_bytes = mpz_to_fixed_bytes(mac_key, 32);
    auto iv_bytes = mpz_to_fixed_bytes(iv, 16);
    auto pt_bytes = mpz_to_fixed_bytes(plaintext, plaintext_size);
    auto ct_bytes = aes256_cbc_crypt(key_bytes, iv_bytes, pt_bytes, true);

    Bytes mac_input = iv_bytes;
    mac_input.insert(mac_input.end(), ct_bytes.begin(), ct_bytes.end());
    auto full_mac = hmac_sha256_bytes(mac_key_bytes.data(), mac_key_bytes.size(),
                                      mac_input.data(), mac_input.size());

    bytes_to_mpz(ct_bytes, ciphertext_out);
    bytes_to_mpz(Bytes(full_mac.begin(), full_mac.begin() + 8), mac_out);
}

inline void decrypt_cbc_then_mac(const mpz_t& message_key,
                                 const mpz_t& mac_key,
                                 const mpz_t& iv,
                                 const mpz_t& ciphertext,
                                 size_t ciphertext_size,
                                 mpz_t& plaintext_out,
                                 mpz_t& mac_out)
{
    auto key_bytes = mpz_to_fixed_bytes(message_key, 32);
    auto mac_key_bytes = mpz_to_fixed_bytes(mac_key, 32);
    auto iv_bytes = mpz_to_fixed_bytes(iv, 16);
    auto ct_bytes = mpz_to_fixed_bytes(ciphertext, ciphertext_size);

    Bytes mac_input = iv_bytes;
    mac_input.insert(mac_input.end(), ct_bytes.begin(), ct_bytes.end());
    auto full_mac = hmac_sha256_bytes(mac_key_bytes.data(), mac_key_bytes.size(),
                                      mac_input.data(), mac_input.size());
    auto pt_bytes = aes256_cbc_crypt(key_bytes, iv_bytes, ct_bytes, false);

    bytes_to_mpz(pt_bytes, plaintext_out);
    bytes_to_mpz(Bytes(full_mac.begin(), full_mac.begin() + 8), mac_out);
}

inline void scalar2mpz(const ECElement::Scalar& scalar, mpz_t& z)
{
    bigint tmp;
    to_bigint(tmp, scalar);
    mpz_set(z, tmp.get_mpz_t());
}

inline void mpz2scalar(const mpz_t& z, ECElement::Scalar& scalar)
{
    bigint tmp;
    mpz_set(tmp.get_mpz_t(), z);
    to_gfp(scalar, tmp);
}

inline void coordinate2mpz(const ECElement::Coordinate& coordinate, mpz_t& z)
{
    bigint tmp;
    to_bigint(tmp, coordinate);
    mpz_set(z, tmp.get_mpz_t());
}

inline Bytes coordinate_to_fixed_bytes(const ECElement::Coordinate& coordinate, size_t len = 32)
{
    mpz_t z;
    mpz_init(z);
    coordinate2mpz(coordinate, z);
    Bytes bytes = mpz_to_fixed_bytes(z, len);
    mpz_clear(z);
    return bytes;
}

inline Bytes montgomery_public_key_bytes(const ECElement& point)
{
    return coordinate_to_fixed_bytes(point.montgomery_u(), 32);
}

inline Bytes montgomery_public_key_bytes(const MontgomeryPoint& point)
{
    return coordinate_to_fixed_bytes(point.u, 32);
}

inline void mpz2coordinate(const mpz_t& z, ECElement::Coordinate& coordinate)
{
    bigint tmp;
    mpz_set(tmp.get_mpz_t(), z);
    to_gfp(coordinate, tmp);
}

inline void coordinate2scalar(const ECElement::Coordinate& coordinate, ECElement::Scalar& scalar)
{
    bigint tmp;
    to_bigint(tmp, coordinate);
    to_gfp(scalar, tmp);
}

inline ECElement::Scalar coordinate2scalar(const ECElement& R)
{
    ECElement::Scalar r;
    coordinate2scalar(R.x(), r);
    return r;
}

inline void pack_mpz(mpz_t& z, octetStream& os)
{
    size_t n_bytes = 0;
    octet* bytes = (octet*) mpz_export(nullptr, &n_bytes, 1, 1, 1, 0, z);

    os.store_int(n_bytes, 8);
    os.append(bytes, n_bytes);

    free(bytes);
}

inline void unpack_mpz(mpz_t& z, octetStream& os)
{
    size_t n_bytes = os.get_int(8);
    octet* bytes = os.consume(n_bytes);

    mpz_set_ui(z, 0);
    mpz_import(z, n_bytes, 1, 1, 1, 0, bytes);
}

void generate_random_mpz(mpz_t& value, size_t byte_len = 32)
{
    unsigned char* value_bytes = new unsigned char[byte_len];
    if (RAND_bytes(value_bytes, byte_len) != 1)
        throw std::runtime_error("OpenSSL RAND_bytes failed for value");
    mpz_import(value, byte_len, 1, 1, 1, 0, value_bytes);
    delete[] value_bytes;
}

inline int mpz2int(mpz_t v)
{
    if (!mpz_fits_sint_p(v))
        throw std::runtime_error("mpz_t out of int range");
    return static_cast<int>(mpz_get_si(v));
}

inline void compute_mpz_commitment(const mpz_t share, mpz_t commitment)
{
    size_t n_bytes = 0;
    unsigned char* share_bytes =
        (unsigned char*) mpz_export(nullptr, &n_bytes, 1, 1, 1, 0, share);

    unsigned char digest[SHA256_DIGEST_LENGTH];
    unsigned char dummy = 0;

    SHA256(n_bytes > 0 ? share_bytes : &dummy, n_bytes, digest);

    mpz_import(commitment, SHA256_DIGEST_LENGTH, 1, 1, 1, 0, digest);

    if (share_bytes != nullptr)
        free(share_bytes);
}

inline Bytes concat_msg_nonce_r(const mpz_t msg, const mpz_t nonce, const mpz_t r)
{
    Bytes msg_bytes = mpz_to_fixed_bytes(msg, 16);
    Bytes nonce_bytes = mpz_to_fixed_bytes(nonce, 16);
    Bytes r_bytes = mpz_to_fixed_bytes(r, 16);
    Bytes result;
    result.reserve(msg_bytes.size() + nonce_bytes.size() + r_bytes.size());
    result.insert(result.end(), msg_bytes.begin(), msg_bytes.end());
    result.insert(result.end(), nonce_bytes.begin(), nonce_bytes.end());
    result.insert(result.end(), r_bytes.begin(), r_bytes.end());
    return result;
}

inline bool verify_commitment(const mpz_t msg, const mpz_t nonce, const mpz_t r, const mpz_t commitment)
{
    Bytes input_bytes = concat_msg_nonce_r(msg, nonce, r);

    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(input_bytes.data(), input_bytes.size(), hash);

    mpz_t recomputed_commitment;
    mpz_init(recomputed_commitment);
    bytes_to_mpz(Bytes(hash, hash + SHA256_DIGEST_LENGTH), recomputed_commitment);

    bool valid = (mpz_cmp(recomputed_commitment, commitment) == 0);
    mpz_clear(recomputed_commitment);
    return valid;
}

inline bool verify_srauthn_commitment(const mpz_t sid,
                                      const mpz_t req,
                                      const mpz_t r,
                                      const mpz_t commitment)
{
    Bytes sid_bytes = mpz_to_fixed_bytes(sid, 16);
    Bytes req_bytes = mpz_to_fixed_bytes(req, 16);
    Bytes r_bytes = mpz_to_fixed_bytes(r, 16);
    Bytes input_bytes;
    input_bytes.reserve(
        sid_bytes.size() + req_bytes.size() + r_bytes.size());
    input_bytes.insert(input_bytes.end(), sid_bytes.begin(), sid_bytes.end());
    input_bytes.insert(input_bytes.end(), req_bytes.begin(), req_bytes.end());
    input_bytes.insert(input_bytes.end(), r_bytes.begin(), r_bytes.end());

    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(input_bytes.data(), input_bytes.size(), hash);

    mpz_t recomputed_commitment;
    mpz_init(recomputed_commitment);
    bytes_to_mpz(Bytes(hash, hash + SHA256_DIGEST_LENGTH), recomputed_commitment);

    bool valid = (mpz_cmp(recomputed_commitment, commitment) == 0);
    mpz_clear(recomputed_commitment);
    return valid;
}

inline void compute_auth_prf(const mpz_t nonce, const mpz_t r, int server_id, mpz_t out)
{
    if (server_id < 0)
        throw std::invalid_argument("negative authentication server id");

    // Pi_j = PRF_r(nonce_c || j), where protocol server indices are 1..3.
    Bytes r_bytes = mpz_to_fixed_bytes(r, 32);
    Bytes nonce_bytes = mpz_to_fixed_bytes(nonce, 16);
    Bytes input_bytes;
    input_bytes.reserve(nonce_bytes.size() + 4);
    input_bytes.insert(input_bytes.end(), nonce_bytes.begin(), nonce_bytes.end());
    const unsigned int protocol_index = static_cast<unsigned int>(server_id + 1);
    input_bytes.push_back(static_cast<unsigned char>((protocol_index >> 24) & 0xff));
    input_bytes.push_back(static_cast<unsigned char>((protocol_index >> 16) & 0xff));
    input_bytes.push_back(static_cast<unsigned char>((protocol_index >> 8) & 0xff));
    input_bytes.push_back(static_cast<unsigned char>(protocol_index & 0xff));

    auto mac = hmac_sha256_bytes(
        r_bytes.data(), r_bytes.size(),
        input_bytes.data(), input_bytes.size());
    bytes_to_mpz(Bytes(mac.begin(), mac.end()), out);
}

inline void generate_random_scalar(ECElement::Scalar& scalar)
{
    SeededPRNG G;
    scalar.randomize(G);
}

inline void generate_random_coordinate(ECElement::Coordinate& coordinate)
{
    SeededPRNG G;
    coordinate.randomize(G);
}

inline void generate_ec_key_pair(ECElement::Scalar& private_key, ECElement& public_key)
{
    generate_random_scalar(private_key);
    public_key = ECElement(private_key);
}


ECElement::Coordinate open_cpShare(cpShare& share, const ECElement::Coordinate& mac_key, Player& player)
{
    cpShare::MAC_Check MCcp(mac_key);
    MCcp.init_open(player);
    MCcp.prepare_open(share);
    MCcp.exchange(player);
    ECElement::Coordinate opened = MCcp.finalize_open();
    MCcp.Check(player);
    return opened;
}

ECElement::Scalar open_pShare(pShare& share, const ECElement::Scalar& mac_key, Player& player)
{
    pShare::MAC_Check MCp(mac_key);
    MCp.init_open(player);
    MCp.prepare_open(share);
    MCp.exchange(player);
    ECElement::Scalar opened = MCp.finalize_open();
    MCp.Check(player);
    return opened;
}

ECElement open_cShare(cShare& share, const ECElement::Scalar& mac_key, Player& player)
{
    cShare::MAC_Check MCc(mac_key);
    MCc.init_open(player);
    MCc.prepare_open(share);
    MCc.exchange(player);
    ECElement opened = MCc.finalize_open();
    MCc.Check(player);
    return opened;
}

template <class T>
inline void to_bigint_for_print(bigint& out, const T& value)
{
    to_bigint(out, value);
}

// GMP: const mpz pointer
inline void to_bigint_for_print(bigint& out, mpz_srcptr value)
{
    mpz_set(out.get_mpz_t(), value);
}

// GMP: non-const mpz pointer
inline void to_bigint_for_print(bigint& out, __mpz_struct* value)
{
    mpz_set(out.get_mpz_t(), value);
}

template <class T>
inline void print_mid_hex(const string& name, const T& value, size_t width = 0)
{
    bigint x;
    to_bigint_for_print(x, value);

    string hex = x.get_str(16);
    if (hex.size() > 1 && hex[0] == '-')
    {
        hex = string("-")
            + string(width > hex.size() - 1 ? width - (hex.size() - 1) : 0, '0')
            + hex.substr(1);
    }
    else if (width > hex.size())
    {
        hex.insert(0, width - hex.size(), '0');
    }

    cout << "# " << name << " = 0x" << hex << endl;
}

// Direct overload for GMP const pointer
inline void print_mid_hex(const string& name, mpz_srcptr value, size_t width = 0)
{
    bigint x;
    mpz_set(x.get_mpz_t(), value);

    string hex = x.get_str(16);
    if (hex.size() > 1 && hex[0] == '-')
    {
        hex = string("-")
            + string(width > hex.size() - 1 ? width - (hex.size() - 1) : 0, '0')
            + hex.substr(1);
    }
    else if (width > hex.size())
    {
        hex.insert(0, width - hex.size(), '0');
    }

    cout << "# " << name << " = 0x" << hex << endl;
}

// Direct overload for GMP non-const pointer
inline void print_mid_hex(const string& name, __mpz_struct* value, size_t width = 0)
{
    print_mid_hex(name, static_cast<mpz_srcptr>(value), width);
}

// bytes -> hex
inline void print_mid_hex(const string& name,
                          const vector<unsigned char>& value,
                          size_t width = 0)
{
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');

    for (unsigned char b : value)
        oss << std::setw(2) << static_cast<unsigned int>(b);

    string hex = oss.str();
    if (width > hex.size())
        hex.insert(0, width - hex.size(), '0');

    cout << "# " << name << " = 0x" << hex << endl;
}

#endif
