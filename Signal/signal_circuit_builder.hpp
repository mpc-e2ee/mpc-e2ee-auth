#ifndef SIGNAL_CIRCUIT_BUILDER_HPP
#define SIGNAL_CIRCUIT_BUILDER_HPP

// Backend-independent emp-tool circuit-building helpers shared by the AG2PC
// circuit generator. These only construct gates over emp::Bit and never touch
// any 2PC runtime, so they work under PlainProt circuit recording.

#include <string>
#include <vector>

#include <emp-tool/emp-tool.h>

extern const char* AES_CIRCUIT_PATH;
extern const char* AES_DECRYPT_CIRCUIT_PATH;

// hex/bin
std::string hex_to_binary(const std::string& hex);

// conversion
void bits_to_integer(const std::vector<emp::Bit>& bits, emp::Integer& out);
void integer_to_bits(const emp::Integer& in, std::vector<emp::Bit>& bits, int trim_bits = 0);

// source -> bits
void fill_bits_from_hex(const std::string& hex,
                        std::vector<emp::Bit>& bits,
                        int party);

// crypto helpers
void build_first_iv(std::vector<emp::Bit>& first_iv);
void chainsha256(std::vector<emp::Bit>& input_bits,
                 std::vector<emp::Bit>& iv_bits,
                 std::vector<emp::Bit>& out_256bit);

void concatenate_bitstream(const std::vector<emp::Bit>& first,
                           const std::vector<emp::Bit>& second,
                           std::vector<emp::Bit>& total);

void xor_bits(const std::vector<emp::Bit>& a,
              const std::vector<emp::Bit>& b,
              std::vector<emp::Bit>& out);

void build_padded_key_block(const std::vector<emp::Bit>& key_256bit,
                            std::vector<emp::Bit>& out_512bit,
                            const std::string& pad_byte_hex);

void hmac(std::vector<emp::Bit>& first_iv,
          std::vector<emp::Bit>& key,
          std::vector<emp::Bit>& message,
          std::vector<emp::Bit>& total_hmac_out256bit);

// arithmetic
void add_mod(std::vector<emp::Bit>& secret1,
             std::vector<emp::Bit>& secret2,
             std::vector<emp::Bit>& prime,
             std::vector<emp::Bit>& sum_256bits);

#endif
