#include "signal_circuit_builder.hpp"

#include <algorithm>
#include <bitset>
#include <cctype>

using emp::Bit;
using emp::BristolFashion;
using emp::Integer;
using emp::PUBLIC;

const char* AES_CIRCUIT_PATH =
    "/usr/local/include/emp-tool/circuits/files/bristol_fashion/aes_256.txt";
const char* AES_DECRYPT_CIRCUIT_PATH =
    "Programs/Circuits/aes_256_decrypt.txt";

namespace
{
const char* SHA256_CIRCUIT_PATH =
    "/usr/local/include/emp-tool/circuits/files/bristol_fashion/sha256.txt";

inline int hex_to_nibble(char c)
{
    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}

inline int compute_sha256_padding_k(int bit_len, int nr_blk)
{
    int k;
    do
    {
        k = 512 * (nr_blk + 1) - bit_len - 64 - 1;
        nr_blk++;
    } while (k < 0);
    return k;
}

inline void build_sha256_blocks(const std::vector<Bit>& input_bits,
                                std::vector<Integer>& blocks)
{
    int bit_len = static_cast<int>(input_bits.size());
    int nr_blk = bit_len / 512;
    int padding_k = compute_sha256_padding_k(bit_len, nr_blk);
    int total_in_bits = bit_len + 1 + 64 + padding_k;
    int block_count = total_in_bits / 512;

    blocks.assign(block_count, Integer(512, 0, PUBLIC));

    Integer zerobit(1, 0, PUBLIC);
    Integer onebit(1, 1, PUBLIC);

    std::string len_bin = std::bitset<64>(bit_len).to_string();
    std::reverse(len_bin.begin(), len_bin.end());

    int i = 0;
    int j = 0;
    int tmp_j = 0;

    while (j < 64)
    {
        blocks[0][j] = len_bin[j] == '1' ? onebit[0] : zerobit[0];
        j++;
    }

    while (j < padding_k + 64)
    {
        tmp_j = j % 512;
        if (tmp_j == 0)
            i++;
        blocks[i][tmp_j] = zerobit[0];
        j++;
        tmp_j++;
    }

    blocks[i][tmp_j] = onebit[0];
    j++;

    int count = 0;
    while (j < bit_len + padding_k + 65)
    {
        tmp_j = j % 512;
        if (tmp_j == 0)
            i++;
        blocks[i][tmp_j] = input_bits[count++];
        j++;
    }
}
} // namespace

std::string hex_to_binary(const std::string& hex)
{
    std::string bin;
    bin.reserve(hex.size() * 4);

    for (char c : hex)
    {
        int v = hex_to_nibble(c);
        bin.push_back((v & 8) ? '1' : '0');
        bin.push_back((v & 4) ? '1' : '0');
        bin.push_back((v & 2) ? '1' : '0');
        bin.push_back((v & 1) ? '1' : '0');
    }

    return bin;
}

void bits_to_integer(const std::vector<Bit>& bits, Integer& out)
{
    int len = static_cast<int>(bits.size());
    for (int i = 0; i < len; i++)
        out[i] = bits[i];
}

void integer_to_bits(const Integer& in, std::vector<Bit>& bits, int trim_bits)
{
    int len = in.size();
    bits.clear();
    bits.reserve(len - trim_bits);
    for (int i = 0; i < len - trim_bits; i++)
        bits.push_back(in[i]);
}

void fill_bits_from_hex(const std::string& hex, std::vector<Bit>& bits, int party)
{
    std::string bin = hex_to_binary(hex);
    std::reverse(bin.begin(), bin.end());

    bits.clear();
    bits.reserve(bin.size());
    for (char c : bin)
        bits.push_back(Bit(c == '1', party));
}

void build_first_iv(std::vector<Bit>& first_iv)
{
    fill_bits_from_hex(
        "6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19",
        first_iv,
        PUBLIC);
}

void chainsha256(std::vector<Bit>& input_bits,
                 std::vector<Bit>& iv_bits,
                 std::vector<Bit>& out_256bit)
{
    Integer inp(512 + 256, 0, PUBLIC);
    std::vector<Integer> in_blocks;
    build_sha256_blocks(input_bits, in_blocks);

    std::vector<Integer> out(in_blocks.size() + 1, Integer(256, 0, PUBLIC));
    BristolFashion cf(SHA256_CIRCUIT_PATH);

    for (int i = 0; i < 256; i++)
        out[in_blocks.size()][i] = iv_bits[i];

    for (int i = static_cast<int>(in_blocks.size()) - 1; i >= 0; i--)
    {
        for (int j = 0; j < 512; j++)
            inp[j] = in_blocks[i][j];
        for (int j = 0; j < 256; j++)
            inp[j + 512] = out[i + 1][j];
        cf.compute(out[i].bits.data(), inp.bits.data());
    }

    out_256bit.clear();
    out_256bit.reserve(256);
    for (int i = 0; i < 256; i++)
        out_256bit.push_back(out[0][i]);
}

void concatenate_bitstream(const std::vector<Bit>& first,
                           const std::vector<Bit>& second,
                           std::vector<Bit>& total)
{
    total.clear();
    total.reserve(first.size() + second.size());

    for (const auto& b : second)
        total.push_back(b);
    for (const auto& b : first)
        total.push_back(b);
}

void xor_bits(const std::vector<Bit>& a,
              const std::vector<Bit>& b,
              std::vector<Bit>& out)
{
    out.clear();
    out.reserve(a.size());
    for (size_t i = 0; i < a.size(); ++i)
        out.push_back(a[i] ^ b[i]);
}

void build_padded_key_block(const std::vector<Bit>& key_256bit,
                            std::vector<Bit>& out_512bit,
                            const std::string& pad_byte_hex)
{
    out_512bit.clear();
    out_512bit.reserve(512);

    for (int i = 0; i < 512 - static_cast<int>(key_256bit.size()); i++)
        out_512bit.push_back(Bit(false, PUBLIC));
    for (const auto& b : key_256bit)
        out_512bit.push_back(b);

    std::string key_pad;
    for (int i = 0; i < 64; i++)
        key_pad += pad_byte_hex;

    std::vector<Bit> pad_bits;
    fill_bits_from_hex(key_pad, pad_bits, PUBLIC);

    for (int i = 0; i < 512; i++)
        out_512bit[i] ^= pad_bits[i];
}

void hmac(std::vector<Bit>& first_iv,
          std::vector<Bit>& key,
          std::vector<Bit>& message,
          std::vector<Bit>& total_hmac_out256bit)
{
    std::vector<Bit> ipad_block;
    build_padded_key_block(key, ipad_block, "36");

    std::vector<Bit> inner_input;
    concatenate_bitstream(ipad_block, message, inner_input);

    std::vector<Bit> inner_hash;
    chainsha256(inner_input, first_iv, inner_hash);

    std::vector<Bit> opad_block;
    build_padded_key_block(key, opad_block, "5c");

    std::vector<Bit> outer_input;
    concatenate_bitstream(opad_block, inner_hash, outer_input);

    total_hmac_out256bit.clear();
    chainsha256(outer_input, first_iv, total_hmac_out256bit);
}

void add_mod(std::vector<Bit>& secret1,
             std::vector<Bit>& secret2,
             std::vector<Bit>& prime,
             std::vector<Bit>& sum_256bits)
{
    Integer a(260, 0, PUBLIC);
    Integer b(260, 0, PUBLIC);
    Integer p(260, 0, PUBLIC);

    bits_to_integer(secret1, a);
    bits_to_integer(secret2, b);
    bits_to_integer(prime, p);

    Integer sum = (a + b) % p;
    integer_to_bits(sum, sum_256bits, 4);
}
