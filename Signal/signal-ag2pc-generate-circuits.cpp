#include "signal_ag2pc.hpp"
#include "signal_circuit_builder.hpp"

#include <emp-tool/emp-tool.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <vector>

namespace
{

using Bits = std::vector<emp::Bit>;

struct PrivateInputs
{
    Bits bob;
    Bits alice;

    PrivateInputs(std::size_t bob_bits, std::size_t alice_bits)
    {
        bob.reserve(bob_bits);
        alice.reserve(alice_bits);

        // The installed AG2PC v0.3 C2PC runtime assigns Bristol's first
        // input group to BOB and its second group to ALICE. PlainProt labels
        // its n1 group as ALICE and n2 as BOB, so the recording party tags
        // are intentionally inverted here.
        for (std::size_t i = 0; i < bob_bits; ++i)
            bob.emplace_back(false, emp::ALICE);
        for (std::size_t i = 0; i < alice_bits; ++i)
            alice.emplace_back(false, emp::BOB);
    }
};

Bits slice(const Bits& bits, std::size_t offset, std::size_t length)
{
    if (offset + length > bits.size())
        throw std::out_of_range("circuit input slice out of range");
    return Bits(bits.begin() + offset, bits.begin() + offset + length);
}

void append(Bits& out, const Bits& in)
{
    out.insert(out.end(), in.begin(), in.end());
}

Bits xor_bits_copy(const Bits& left, const Bits& right)
{
    if (left.size() != right.size())
        throw std::invalid_argument("XOR input size mismatch");
    Bits out;
    xor_bits(left, right, out);
    return out;
}

Bits add_mod_2exp(const Bits& left, const Bits& right)
{
    if (left.size() != right.size())
        throw std::invalid_argument("addition input size mismatch");

    emp::Integer a(static_cast<int>(left.size() + 1), 0, emp::PUBLIC);
    emp::Integer b(static_cast<int>(right.size() + 1), 0, emp::PUBLIC);
    for (std::size_t i = 0; i < left.size(); ++i)
    {
        a[static_cast<int>(i)] = left[i];
        b[static_cast<int>(i)] = right[i];
    }

    Bits out;
    integer_to_bits(a + b, out, 1);
    return out;
}

Bits add_mod_ed25519(const Bits& left, const Bits& right)
{
    Bits prime;
    fill_bits_from_hex(
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
        prime,
        emp::PUBLIC);
    Bits left_copy = left;
    Bits right_copy = right;
    Bits out;
    add_mod(left_copy, right_copy, prime, out);
    return out;
}

Bits reconstruct_additive_3_of_3_ed25519(const Bits& share1,
                                         const Bits& share2,
                                         const Bits& share3)
{
    if (share1.size() != 256 || share2.size() != 256 ||
        share3.size() != 256)
        throw std::invalid_argument(
            "3-party additive reconstruction requires 256-bit shares");

    // Additive sharing: secret = s1 + s2 + s3 mod p.  The wider integers keep
    // every intermediate non-negative and below 2^260 (3 * p < 2^258).
    emp::Integer y1(260, 0, emp::PUBLIC);
    emp::Integer y2(260, 0, emp::PUBLIC);
    emp::Integer y3(260, 0, emp::PUBLIC);
    emp::Integer prime(260, 0, emp::PUBLIC);
    bits_to_integer(share1, y1);
    bits_to_integer(share2, y2);
    bits_to_integer(share3, y3);

    Bits prime_bits;
    fill_bits_from_hex(
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
        prime_bits,
        emp::PUBLIC);
    bits_to_integer(prime_bits, prime);

    const emp::Integer secret = (y1 + y2 + y3) % prime;

    Bits out;
    integer_to_bits(secret, out, 4);
    return out;
}

emp::Bit equal_bits(const Bits& left, const Bits& right)
{
    if (left.size() != right.size())
        throw std::invalid_argument("equality input size mismatch");
    emp::Bit equal(true, emp::PUBLIC);
    for (std::size_t i = 0; i < left.size(); ++i)
        equal = equal & !(left[i] ^ right[i]);
    return equal;
}

void reveal_outputs(const Bits& bits)
{
    for (const auto& bit : bits)
        (void)bit.reveal<bool>(emp::PUBLIC);
}

void reveal_output(const emp::Bit& bit)
{
    (void)bit.reveal<bool>(emp::PUBLIC);
}

void aes_block(const Bits& key,
               const Bits& input,
               Bits& output,
               const char* circuit_path)
{
    if (key.size() != 256 || input.size() != 128)
        throw std::invalid_argument("AES block circuit input size mismatch");

    emp::Integer in(384, 0, emp::PUBLIC);
    emp::Integer out(128, 0, emp::PUBLIC);
    for (int i = 0; i < 256; ++i)
        in[i] = key[i];
    for (int i = 0; i < 128; ++i)
        in[i + 256] = input[i];

    emp::BristolFashion circuit(circuit_path);
    circuit.compute(out.bits.data(), in.bits.data());
    integer_to_bits(out, output, 0);
}

Bits encrypt_cbc(const Bits& key, const Bits& iv, const Bits& plaintext)
{
    if (plaintext.empty() || plaintext.size() % 128 != 0)
        throw std::invalid_argument("CBC plaintext must contain whole blocks");

    Bits ciphertext(plaintext.size(), emp::Bit(false, emp::PUBLIC));
    Bits previous = iv;
    const std::size_t block_count = plaintext.size() / 128;
    for (std::size_t stream_block = 0; stream_block < block_count;
         ++stream_block)
    {
        const std::size_t offset = (block_count - 1 - stream_block) * 128;
        Bits block = slice(plaintext, offset, 128);
        Bits chained = xor_bits_copy(block, previous);
        Bits encrypted;
        aes_block(key, chained, encrypted, AES_CIRCUIT_PATH);
        std::copy(
            encrypted.begin(), encrypted.end(), ciphertext.begin() + offset);
        previous = std::move(encrypted);
    }
    return ciphertext;
}

Bits decrypt_cbc(const Bits& key, const Bits& iv, const Bits& ciphertext)
{
    if (ciphertext.empty() || ciphertext.size() % 128 != 0)
        throw std::invalid_argument("CBC ciphertext must contain whole blocks");

    Bits plaintext(ciphertext.size(), emp::Bit(false, emp::PUBLIC));
    Bits previous = iv;
    const std::size_t block_count = ciphertext.size() / 128;
    for (std::size_t stream_block = 0; stream_block < block_count;
         ++stream_block)
    {
        const std::size_t offset = (block_count - 1 - stream_block) * 128;
        Bits block = slice(ciphertext, offset, 128);
        Bits decrypted;
        aes_block(key, block, decrypted, AES_DECRYPT_CIRCUIT_PATH);
        Bits clear = xor_bits_copy(decrypted, previous);
        std::copy(clear.begin(), clear.end(), plaintext.begin() + offset);
        previous = std::move(block);
    }
    return plaintext;
}

Bits hmac_bits(Bits key, Bits message)
{
    Bits first_iv;
    build_first_iv(first_iv);
    Bits out;
    hmac(first_iv, key, message, out);
    return out;
}

Bits hmac_message(const Bits& nonce, const Bits& ciphertext)
{
    Bits message;
    concatenate_bitstream(nonce, ciphertext, message);
    return message;
}

Bits truncated_mac(const Bits& key,
                   const Bits& nonce,
                   const Bits& ciphertext)
{
    Bits full = hmac_bits(key, hmac_message(nonce, ciphertext));
    return slice(full, 192, 64);
}

Bits hkdf_extract_zero_salt(Bits ikm)
{
    Bits zero_salt;
    fill_bits_from_hex(
        "0000000000000000000000000000000000000000000000000000000000000000",
        zero_salt,
        emp::PUBLIC);
    return hmac_bits(zero_salt, std::move(ikm));
}

Bits hkdf_expand(Bits prk, int block_count)
{
    Bits out;
    Bits previous;
    for (int block = 1; block <= block_count; ++block)
    {
        char counter_hex[3];
        std::snprintf(counter_hex, sizeof(counter_hex), "%02x", block);
        Bits counter;
        fill_bits_from_hex(counter_hex, counter, emp::PUBLIC);

        Bits message;
        if (previous.empty())
            message = counter;
        else
            concatenate_bitstream(previous, counter, message);
        previous = hmac_bits(prk, message);
        append(out, previous);
    }
    return out;
}

std::pair<Bits, Bits> hkdf_r_body(const Bits& rk, const Bits& dh_x)
{
    Bits prk = hmac_bits(dh_x, rk);
    // Only the first two 256-bit blocks are consumed by HKDF-R.  Expanding
    // four blocks doubled the SHA-256 work while the extra 512 bits were
    // immediately discarded.
    Bits outputs = hkdf_expand(prk, 2);
    return {slice(outputs, 0, 256), slice(outputs, 256, 256)};
}

Bits hkdf_init_prk(const std::vector<Bits>& words)
{
    if (words.empty())
        throw std::invalid_argument("HKDF init requires input words");
    Bits ikm = words.front();
    for (std::size_t i = 1; i < words.size(); ++i)
    {
        Bits combined;
        concatenate_bitstream(ikm, words[i], combined);
        ikm.swap(combined);
    }
    return hkdf_extract_zero_salt(ikm);
}

Bits hkdf_init_first_block(const std::vector<Bits>& words)
{
    Bits outputs = hkdf_expand(hkdf_init_prk(words), 1);
    return slice(outputs, 0, 256);
}

std::pair<Bits, Bits> hkdf_init_body(const std::vector<Bits>& words)
{
    // The callers only use 64 bytes (two 256-bit blocks).
    Bits outputs = hkdf_expand(hkdf_init_prk(words), 2);
    return {slice(outputs, 0, 256), slice(outputs, 256, 256)};
}

Bits xor_with_mask(const Bits& secret, const Bits& mask)
{
    return xor_bits_copy(secret, mask);
}

void generate_commit_round2()
{
    const auto& spec = signal_ag2pc::circuit_spec("commit-round2-128");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits bob_msg1 = slice(in.bob, 0, 128);
    Bits bob_msg2 = slice(in.bob, 128, 128);
    Bits bob_share = slice(in.bob, 256, 128);
    Bits alice_msg1 = slice(in.alice, 0, 128);
    Bits alice_msg2 = slice(in.alice, 128, 128);
    Bits alice_share = slice(in.alice, 256, 128);

    emp::Bit valid =
        equal_bits(bob_msg1, alice_msg1) & equal_bits(bob_msg2, alice_msg2);
    Bits secret3 = xor_bits_copy(bob_share, alice_share);
    Bits hash_input;
    append(hash_input, secret3);
    append(hash_input, alice_msg2);
    append(hash_input, alice_msg1);

    Bits iv;
    build_first_iv(iv);
    Bits hash;
    chainsha256(hash_input, iv, hash);
    reveal_outputs(hash);
    reveal_output(valid);
}

void generate_commit_srauthn()
{
    const auto& spec = signal_ag2pc::circuit_spec("commit-srauthn-384");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits bob_sid = slice(in.bob, 0, 128);
    Bits bob_req = slice(in.bob, 128, 128);
    Bits bob_share = slice(in.bob, 256, 128);
    Bits alice_sid = slice(in.alice, 0, 128);
    Bits alice_req = slice(in.alice, 128, 128);
    Bits alice_share = slice(in.alice, 256, 128);

    emp::Bit valid = equal_bits(bob_sid, alice_sid) &
                     equal_bits(bob_req, alice_req);
    Bits r = add_mod_2exp(bob_share, alice_share);
    Bits hash_input;
    append(hash_input, r);
    append(hash_input, alice_req);
    append(hash_input, alice_sid);

    Bits iv;
    build_first_iv(iv);
    Bits hash;
    chainsha256(hash_input, iv, hash);
    reveal_outputs(hash);
    reveal_output(valid);
}

void generate_aes_encrypt_public(std::size_t plaintext_bits)
{
    const std::string name =
        "aes-encrypt-" + std::to_string(plaintext_bits);
    const auto& spec = signal_ag2pc::circuit_spec(name);
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits msg_key = xor_bits_copy(
        slice(in.bob, 0, 256), slice(in.alice, 0, 256));
    Bits mac_key = xor_bits_copy(
        slice(in.bob, 256, 256), slice(in.alice, 256, 256));
    Bits bob_nonce = slice(in.bob, 512, 128);
    Bits bob_plaintext = slice(in.bob, 640, plaintext_bits);
    Bits alice_nonce = slice(in.alice, 512, 128);
    Bits alice_plaintext = slice(in.alice, 640, plaintext_bits);

    emp::Bit valid = equal_bits(bob_nonce, alice_nonce) &
                     equal_bits(bob_plaintext, alice_plaintext);
    Bits ciphertext = encrypt_cbc(msg_key, alice_nonce, alice_plaintext);
    Bits mac = truncated_mac(mac_key, alice_nonce, ciphertext);
    reveal_outputs(ciphertext);
    reveal_outputs(mac);
    reveal_output(valid);
}

void generate_aes_encrypt_mixed()
{
    const auto& spec = signal_ag2pc::circuit_spec("aes-encrypt-mixed-384");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits msg_key = xor_bits_copy(
        slice(in.bob, 0, 256), slice(in.alice, 0, 256));
    Bits mac_key = xor_bits_copy(
        slice(in.bob, 256, 256), slice(in.alice, 256, 256));
    Bits bob_nonce = slice(in.bob, 512, 128);
    Bits bob_p1 = slice(in.bob, 640, 128);
    Bits bob_p2 = slice(in.bob, 768, 128);
    Bits share = xor_bits_copy(
        slice(in.bob, 896, 128), slice(in.alice, 896, 128));
    Bits alice_nonce = slice(in.alice, 512, 128);
    Bits alice_p1 = slice(in.alice, 640, 128);
    Bits alice_p2 = slice(in.alice, 768, 128);

    emp::Bit valid = equal_bits(bob_nonce, alice_nonce) &
                     equal_bits(bob_p1, alice_p1) &
                     equal_bits(bob_p2, alice_p2);
    Bits plaintext;
    append(plaintext, share);
    append(plaintext, alice_p2);
    append(plaintext, alice_p1);
    Bits ciphertext = encrypt_cbc(msg_key, alice_nonce, plaintext);
    Bits mac = truncated_mac(mac_key, alice_nonce, ciphertext);
    reveal_outputs(ciphertext);
    reveal_outputs(mac);
    reveal_output(valid);
}

void generate_aes_encrypt_auth()
{
    const auto& spec = signal_ag2pc::circuit_spec("aes-encrypt-auth-512");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits msg_key = xor_bits_copy(
        slice(in.bob, 0, 256), slice(in.alice, 0, 256));
    Bits mac_key = xor_bits_copy(
        slice(in.bob, 256, 256), slice(in.alice, 256, 256));
    Bits bob_nonce = slice(in.bob, 512, 128);
    Bits alice_nonce = slice(in.alice, 512, 128);
    Bits bob_sid = slice(in.bob, 640, 128);
    Bits alice_sid = slice(in.alice, 640, 128);
    Bits bob_id = slice(in.bob, 768, 128);
    Bits alice_id = slice(in.alice, 768, 128);
    Bits nonce_c = add_mod_2exp(
        slice(in.bob, 896, 128), slice(in.alice, 896, 128));
    Bits r = add_mod_2exp(
        slice(in.bob, 1024, 128), slice(in.alice, 1024, 128));

    emp::Bit valid = equal_bits(bob_nonce, alice_nonce) &
                     equal_bits(bob_sid, alice_sid) &
                     equal_bits(bob_id, alice_id);

    Bits plaintext;
    append(plaintext, r);
    append(plaintext, nonce_c);
    append(plaintext, alice_id);
    append(plaintext, alice_sid);
    Bits ciphertext = encrypt_cbc(msg_key, alice_nonce, plaintext);
    Bits mac = truncated_mac(mac_key, alice_nonce, ciphertext);
    reveal_outputs(ciphertext);
    reveal_outputs(mac);
    reveal_output(valid);
}

void generate_aes_encrypt_srauthn()
{
    const auto& spec = signal_ag2pc::circuit_spec("aes-encrypt-srauthn-384");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits msg_key = xor_bits_copy(
        slice(in.bob, 0, 256), slice(in.alice, 0, 256));
    Bits mac_key = xor_bits_copy(
        slice(in.bob, 256, 256), slice(in.alice, 256, 256));
    Bits bob_nonce = slice(in.bob, 512, 128);
    Bits alice_nonce = slice(in.alice, 512, 128);
    Bits bob_sid = slice(in.bob, 640, 128);
    Bits alice_sid = slice(in.alice, 640, 128);
    Bits bob_req = slice(in.bob, 768, 128);
    Bits alice_req = slice(in.alice, 768, 128);
    Bits r = add_mod_2exp(
        slice(in.bob, 896, 128), slice(in.alice, 896, 128));

    emp::Bit valid = equal_bits(bob_nonce, alice_nonce) &
                     equal_bits(bob_sid, alice_sid) &
                     equal_bits(bob_req, alice_req);
    Bits plaintext;
    append(plaintext, r);
    append(plaintext, alice_req);
    append(plaintext, alice_sid);
    Bits ciphertext = encrypt_cbc(msg_key, alice_nonce, plaintext);
    Bits mac = truncated_mac(mac_key, alice_nonce, ciphertext);
    reveal_outputs(ciphertext);
    reveal_outputs(mac);
    reveal_output(valid);
}

void generate_aes_decrypt(std::size_t ciphertext_bits)
{
    const std::string name =
        "aes-decrypt-" + std::to_string(ciphertext_bits);
    const auto& spec = signal_ag2pc::circuit_spec(name);
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits msg_key = xor_bits_copy(
        slice(in.bob, 0, 256), slice(in.alice, 0, 256));
    Bits mac_key = xor_bits_copy(
        slice(in.bob, 256, 256), slice(in.alice, 256, 256));
    Bits bob_nonce = slice(in.bob, 512, 128);
    Bits alice_nonce = slice(in.alice, 512, 128);
    Bits bob_ciphertext = slice(in.bob, 640, ciphertext_bits);
    Bits alice_ciphertext = slice(in.alice, 640, ciphertext_bits);
    Bits bob_received_mac = slice(in.bob, 640 + ciphertext_bits, 64);
    Bits alice_received_mac =
        slice(in.alice, 640 + ciphertext_bits, 64);

    emp::Bit public_valid =
        equal_bits(bob_nonce, alice_nonce) &
        equal_bits(bob_ciphertext, alice_ciphertext) &
        equal_bits(bob_received_mac, alice_received_mac);
    Bits mac = truncated_mac(mac_key, alice_nonce, alice_ciphertext);
    emp::Bit mac_valid = equal_bits(mac, alice_received_mac);
    emp::Bit valid = public_valid & mac_valid;

    Bits plaintext = decrypt_cbc(msg_key, alice_nonce, alice_ciphertext);
    for (auto& bit : plaintext)
        bit = bit & valid;
    reveal_outputs(plaintext);
    reveal_outputs(mac);
    reveal_output(valid);
}

Bits prf_body(const Bits& nonce, const Bits& r, const Bits& server_id)
{
    Bits key = r;
    while (key.size() < 256)
        key.emplace_back(false, emp::PUBLIC);
    Bits message;
    append(message, server_id);
    append(message, nonce);
    return hmac_bits(key, message);
}

Bits subtract_mod_2exp(const Bits& value, const Bits& mask)
{
    if (value.size() != mask.size())
        throw std::invalid_argument("masked output size mismatch");
    emp::Integer value_integer(
        static_cast<int>(value.size()), 0, emp::PUBLIC);
    emp::Integer mask_integer(
        static_cast<int>(mask.size()), 0, emp::PUBLIC);
    bits_to_integer(value, value_integer);
    bits_to_integer(mask, mask_integer);
    Bits result;
    integer_to_bits(value_integer - mask_integer, result, 0);
    return result;
}

void generate_authn_credentials()
{
    const auto& spec = signal_ag2pc::circuit_spec("authn-credentials");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits nonce = add_mod_2exp(
        slice(in.bob, 0, 128), slice(in.alice, 0, 128));
    Bits r = add_mod_2exp(
        slice(in.bob, 128, 128), slice(in.alice, 128, 128));
    Bits bob_main_mask = slice(in.bob, 256, 256);
    Bits alice_main_mask = slice(in.alice, 256, 256);
    Bits backup_mask = slice(in.alice, 512, 256);

    Bits bob_role_ids = slice(in.bob, 512, 96);
    Bits alice_role_ids = slice(in.alice, 768, 96);
    Bits alice_server_id = slice(alice_role_ids, 0, 32);
    Bits bob_server_id = slice(alice_role_ids, 32, 32);
    Bits backup_server_id = slice(alice_role_ids, 64, 32);

    // A single circuit computes all three values. Each main credential is
    // hidden from the other main server by an owner-provided one-time mask.
    // The backup output is split additively as
    //   pi_backup = backup_mask + (pi_backup - backup_mask) mod 2^256.
    reveal_outputs(subtract_mod_2exp(
        prf_body(nonce, r, alice_server_id), alice_main_mask));
    reveal_outputs(subtract_mod_2exp(
        prf_body(nonce, r, bob_server_id), bob_main_mask));
    reveal_outputs(subtract_mod_2exp(
        prf_body(nonce, r, backup_server_id), backup_mask));
    reveal_output(equal_bits(bob_role_ids, alice_role_ids));
}

void generate_hkdf_m()
{
    const auto& spec = signal_ag2pc::circuit_spec("hkdf-m");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits ck = xor_bits_copy(
        slice(in.bob, 0, 256), slice(in.alice, 0, 256));
    Bits ck_mask = slice(in.alice, 256, 256);
    Bits mk_mask = slice(in.alice, 512, 256);
    Bits mac_mask = slice(in.alice, 768, 256);

    Bits msg01;
    fill_bits_from_hex("01", msg01, emp::PUBLIC);
    Bits tmp = hmac_bits(ck, msg01);
    Bits prk = hkdf_extract_zero_salt(tmp);
    Bits expanded = hkdf_expand(prk, 2);
    Bits mk = slice(expanded, 0, 256);
    Bits mac_key = slice(expanded, 256, 256);

    Bits msg00;
    fill_bits_from_hex("00", msg00, emp::PUBLIC);
    Bits ck1 = hmac_bits(ck, msg00);

    reveal_outputs(xor_with_mask(ck1, ck_mask));
    reveal_outputs(xor_with_mask(mk, mk_mask));
    reveal_outputs(xor_with_mask(mac_key, mac_mask));
}

void generate_hkdf_r()
{
    const auto& spec = signal_ag2pc::circuit_spec("hkdf-r");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits rk = xor_bits_copy(
        slice(in.bob, 0, 256), slice(in.alice, 0, 256));
    Bits dh = add_mod_ed25519(
        slice(in.bob, 256, 256), slice(in.alice, 256, 256));
    Bits rk_mask = slice(in.alice, 512, 256);
    Bits ck_mask = slice(in.alice, 768, 256);

    auto secrets = hkdf_r_body(rk, dh);
    reveal_outputs(xor_with_mask(secrets.first, rk_mask));
    reveal_outputs(xor_with_mask(secrets.second, ck_mask));
}

void generate_hkdf_r_double()
{
    const auto& spec = signal_ag2pc::circuit_spec("hkdf-r-double");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits rk = xor_bits_copy(
        slice(in.bob, 0, 256), slice(in.alice, 0, 256));
    Bits dh = add_mod_ed25519(
        slice(in.bob, 256, 256), slice(in.alice, 256, 256));
    Bits rk1_mask = slice(in.alice, 512, 256);
    Bits ck1_mask = slice(in.alice, 768, 256);
    Bits rk2_mask = slice(in.alice, 1024, 256);
    Bits ck2_mask = slice(in.alice, 1280, 256);

    auto first = hkdf_r_body(rk, dh);
    auto second = hkdf_r_body(first.first, dh);
    reveal_outputs(xor_with_mask(first.first, rk1_mask));
    reveal_outputs(xor_with_mask(first.second, ck1_mask));
    reveal_outputs(xor_with_mask(second.first, rk2_mask));
    reveal_outputs(xor_with_mask(second.second, ck2_mask));
}

void generate_hkdf_init()
{
    const auto& spec = signal_ag2pc::circuit_spec("hkdf-r-init");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    std::vector<Bits> words;
    for (std::size_t i = 0; i < 4; ++i)
        words.push_back(add_mod_ed25519(
            slice(in.bob, i * 256, 256),
            slice(in.alice, i * 256, 256)));
    Bits out0_mask = slice(in.alice, 1024, 256);
    Bits out1_mask = slice(in.alice, 1280, 256);

    auto secrets = hkdf_init_body(words);
    reveal_outputs(xor_with_mask(secrets.first, out0_mask));
    reveal_outputs(xor_with_mask(secrets.second, out1_mask));
}

void generate_hkdf_init_2()
{
    const auto& spec = signal_ag2pc::circuit_spec("hkdf-r-init-2");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    std::vector<Bits> words;
    words.push_back(add_mod_ed25519(
        slice(in.bob, 0, 256), slice(in.alice, 0, 256)));
    words.push_back(xor_bits_copy(
        slice(in.bob, 256, 256), slice(in.alice, 256, 256)));
    Bits out0_mask = slice(in.alice, 512, 256);
    Bits out1_mask = slice(in.alice, 768, 256);

    auto secrets = hkdf_init_body(words);
    reveal_outputs(xor_with_mask(secrets.first, out0_mask));
    reveal_outputs(xor_with_mask(secrets.second, out1_mask));
}

void generate_hkdf_init_combined()
{
    const auto& spec =
        signal_ag2pc::circuit_spec("hkdf-r-init-combined");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    std::vector<Bits> initial_words;
    for (std::size_t i = 0; i < 4; ++i)
        initial_words.push_back(add_mod_ed25519(
            slice(in.bob, i * 256, 256),
            slice(in.alice, i * 256, 256)));

    Bits ratchet_dh = add_mod_ed25519(
        slice(in.bob, 1024, 256),
        slice(in.alice, 1024, 256));
    Bits out0_mask = slice(in.alice, 1280, 256);
    Bits out1_mask = slice(in.alice, 1536, 256);

    // Only T(1) from the initial X3DH KDF feeds the ratchet KDF. Generating
    // T(2) here would add a full HMAC expansion whose result is discarded.
    const auto initial_rk = hkdf_init_first_block(initial_words);
    const auto final = hkdf_init_body({ratchet_dh, initial_rk});
    reveal_outputs(xor_with_mask(final.first, out0_mask));
    reveal_outputs(xor_with_mask(final.second, out1_mask));
}

// AGMPC variants expose raw circuit outputs as authenticated bit shares.
// CMPC's FlexOut/FlexIn carries those shares between separately preprocessed
// circuits, so these circuits must not add the two-party output masks used by
// the AG2PC wrappers above.
void generate_agmpc_hkdf_init()
{
    const auto& spec = signal_ag2pc::circuit_spec(
        "agmpc-hkdf-r-init");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    // Bristol exposes two physical input groups, while AGMPC assigns owners
    // per wire. in.bob holds P1 then P2; in.alice holds P3.
    std::vector<Bits> inputs;
    inputs.reserve(4);
    for (std::size_t i = 0; i < 4; ++i)
        inputs.push_back(reconstruct_additive_3_of_3_ed25519(
            slice(in.bob, i * 256, 256),
            slice(in.bob, 1024 + i * 256, 256),
            slice(in.alice, i * 256, 256)));

    reveal_outputs(hkdf_init_first_block(inputs));
}

void generate_agmpc_hkdf_init_2()
{
    const auto& spec = signal_ag2pc::circuit_spec(
        "agmpc-hkdf-r-init-2");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits initial_rk = slice(in.bob, 0, 256);
    Bits ratchet_dh = reconstruct_additive_3_of_3_ed25519(
        slice(in.bob, 256, 256),
        slice(in.bob, 512, 256),
        slice(in.alice, 0, 256));
    const auto final = hkdf_init_body({ratchet_dh, initial_rk});
    reveal_outputs(final.first);
    reveal_outputs(final.second);
}

void generate_agmpc_hkdf_m()
{
    const auto& spec =
        signal_ag2pc::circuit_spec("agmpc-hkdf-m");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);
    Bits ck = slice(in.bob, 0, 256);

    Bits msg01;
    fill_bits_from_hex("01", msg01, emp::PUBLIC);
    Bits tmp = hmac_bits(ck, msg01);
    Bits expanded = hkdf_expand(hkdf_extract_zero_salt(tmp), 2);

    Bits msg00;
    fill_bits_from_hex("00", msg00, emp::PUBLIC);
    Bits ck1 = hmac_bits(ck, msg00);
    reveal_outputs(ck1);
    reveal_outputs(slice(expanded, 0, 256));
    reveal_outputs(slice(expanded, 256, 256));
}

void generate_agmpc_aes_encrypt_128()
{
    const auto& spec =
        signal_ag2pc::circuit_spec("agmpc-aes-encrypt-128");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits msg_key = slice(in.bob, 0, 256);
    Bits mac_key = slice(in.bob, 256, 256);
    Bits nonce = slice(in.bob, 512, 128);
    Bits plaintext = slice(in.bob, 640, 128);
    Bits ciphertext = encrypt_cbc(msg_key, nonce, plaintext);
    Bits mac = truncated_mac(mac_key, nonce, ciphertext);
    reveal_outputs(ciphertext);
    reveal_outputs(mac);
    reveal_output(emp::Bit(true, emp::PUBLIC));
}

Bits public_u32(std::uint32_t value)
{
    Bits bits;
    bits.reserve(32);
    for (int i = 0; i < 32; ++i)
        bits.emplace_back(((value >> i) & 1U) != 0, emp::PUBLIC);
    return bits;
}

void generate_agmpc_authn_credentials()
{
    const auto& spec =
        signal_ag2pc::circuit_spec("agmpc-authn-credentials");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits nonce_full = reconstruct_additive_3_of_3_ed25519(
        slice(in.bob, 0, 256),
        slice(in.bob, 512, 256),
        slice(in.alice, 0, 256));
    Bits r_full = reconstruct_additive_3_of_3_ed25519(
        slice(in.bob, 256, 256),
        slice(in.bob, 768, 256),
        slice(in.alice, 256, 256));
    for (std::uint32_t server_id = 1; server_id <= 3; ++server_id)
        reveal_outputs(prf_body(
            slice(nonce_full, 0, 128),
            slice(r_full, 0, 128),
            public_u32(server_id)));
}

void generate_agmpc_auth_encrypt()
{
    const auto& spec =
        signal_ag2pc::circuit_spec("agmpc-auth-encrypt");
    PrivateInputs in(spec.bob_input_bits, spec.alice_input_bits);

    Bits msg_key = slice(in.bob, 0, 256);
    Bits mac_key = slice(in.bob, 256, 256);
    Bits iv = slice(in.bob, 512, 128);
    Bits sid = slice(in.bob, 640, 128);
    Bits id = slice(in.bob, 768, 128);
    Bits nonce_full = reconstruct_additive_3_of_3_ed25519(
        slice(in.bob, 896, 256),
        slice(in.bob, 1408, 256),
        slice(in.alice, 0, 256));
    Bits r_full = reconstruct_additive_3_of_3_ed25519(
        slice(in.bob, 1152, 256),
        slice(in.bob, 1664, 256),
        slice(in.alice, 256, 256));

    // encrypt_cbc consumes the little-endian bit vector for the integer whose
    // fixed-width byte encoding is sid || id || nonce_c || r.
    Bits plaintext;
    append(plaintext, slice(r_full, 0, 128));
    append(plaintext, slice(nonce_full, 0, 128));
    append(plaintext, id);
    append(plaintext, sid);
    Bits ciphertext = encrypt_cbc(msg_key, iv, plaintext);
    Bits mac = truncated_mac(mac_key, iv, ciphertext);
    reveal_outputs(ciphertext);
    reveal_outputs(mac);
    // Keep the validity output connected to a private wire. A detached PUBLIC
    // constant is not represented by a normal garbled output wire in every
    // EMP-AGMPC/network configuration.
    reveal_output(nonce_full.at(0) ^ !nonce_full.at(0));
}

void generate(const std::string& name, const std::function<void()>& body)
{
    const std::string path = signal_ag2pc::circuit_path(name);
    std::cout << "generating " << path << std::endl;
    emp::setup_plain_prot(true, path);
    body();
    emp::finalize_plain_prot();

    emp::BristolFormat circuit(path.c_str());
    const auto& spec = signal_ag2pc::circuit_spec(name);
    if (circuit.n1 != static_cast<int>(spec.bob_input_bits) ||
        circuit.n2 != static_cast<int>(spec.alice_input_bits) ||
        circuit.n3 != static_cast<int>(spec.output_bits))
        throw std::runtime_error("generated circuit metadata mismatch: " + name);
    std::cout << "  gates=" << circuit.num_gate
              << " wires=" << circuit.num_wire << std::endl;
}

} // namespace

int main(int argc, const char** argv)
{
    const std::string circuit_directory =
        signal_ag2pc::circuit_directory();
    if (::mkdir(circuit_directory.c_str(), 0755) != 0 &&
        errno != EEXIST)
        throw std::runtime_error(
            std::string("cannot create circuit directory: ") +
            std::strerror(errno));

    const std::string only = argc > 1 ? argv[1] : "";
    auto requested = [&](const std::string& name) {
        return only.empty() || only == name;
    };

    if (requested("commit-round2-128"))
        generate("commit-round2-128", generate_commit_round2);
    if (requested("commit-srauthn-384"))
        generate("commit-srauthn-384", generate_commit_srauthn);
    if (requested("aes-encrypt-128"))
        generate("aes-encrypt-128", [] {
            generate_aes_encrypt_public(128);
        });
    for (const std::size_t plaintext_bits :
         {256U, 512U, 1024U, 2048U, 4096U, 8192U})
    {
        const std::string name =
            "aes-encrypt-" + std::to_string(plaintext_bits);
        if (requested(name))
            generate(name, [plaintext_bits] {
                generate_aes_encrypt_public(plaintext_bits);
            });
    }
    if (requested("aes-encrypt-mixed-384"))
        generate("aes-encrypt-mixed-384", generate_aes_encrypt_mixed);
    if (requested("aes-encrypt-auth-512"))
        generate("aes-encrypt-auth-512", generate_aes_encrypt_auth);
    if (requested("aes-encrypt-srauthn-384"))
        generate("aes-encrypt-srauthn-384", generate_aes_encrypt_srauthn);
    if (requested("aes-decrypt-128"))
        generate("aes-decrypt-128", [] { generate_aes_decrypt(128); });
    if (requested("aes-decrypt-256"))
        generate("aes-decrypt-256", [] { generate_aes_decrypt(256); });
    if (requested("aes-decrypt-384"))
        generate("aes-decrypt-384", [] { generate_aes_decrypt(384); });
    if (requested("authn-credentials"))
        generate("authn-credentials", generate_authn_credentials);
    if (requested("hkdf-m"))
        generate("hkdf-m", generate_hkdf_m);
    if (requested("hkdf-r"))
        generate("hkdf-r", generate_hkdf_r);
    if (requested("hkdf-r-double"))
        generate("hkdf-r-double", generate_hkdf_r_double);
    if (requested("hkdf-r-init"))
    {
        generate("hkdf-r-init", generate_hkdf_init);
        // The top-level Makefile knows the legacy target name. Generate the
        // combined circuit alongside it so the optimized Signal backend stays
        // self-contained under Signal/ without changing repository build
        // configuration.
        generate(
            "hkdf-r-init-combined",
            generate_hkdf_init_combined);
    }
    if (requested("hkdf-r-init-2"))
        generate("hkdf-r-init-2", generate_hkdf_init_2);
    if (only == "hkdf-r-init-combined")
        generate(
            "hkdf-r-init-combined",
            generate_hkdf_init_combined);
    if (requested("agmpc-hkdf-r-init"))
        generate("agmpc-hkdf-r-init", generate_agmpc_hkdf_init);
    if (requested("agmpc-hkdf-r-init-2"))
        generate("agmpc-hkdf-r-init-2", generate_agmpc_hkdf_init_2);
    if (requested("agmpc-hkdf-m"))
        generate("agmpc-hkdf-m", generate_agmpc_hkdf_m);
    if (requested("agmpc-aes-encrypt-128"))
        generate(
            "agmpc-aes-encrypt-128",
            generate_agmpc_aes_encrypt_128);
    if (requested("agmpc-authn-credentials"))
        generate(
            "agmpc-authn-credentials",
            generate_agmpc_authn_credentials);
    if (requested("agmpc-auth-encrypt"))
        generate(
            "agmpc-auth-encrypt",
            generate_agmpc_auth_encrypt);

    if (!only.empty())
    {
        try
        {
            (void)signal_ag2pc::circuit_spec(only);
        }
        catch (const std::invalid_argument&)
        {
            std::cerr << "unknown circuit: " << only << std::endl;
            return 2;
        }
    }
    return 0;
}
