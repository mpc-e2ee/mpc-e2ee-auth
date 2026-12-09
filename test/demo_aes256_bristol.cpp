#include <emp-tool/emp-tool.h>
#include <gmp.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace emp;
using namespace std;

using Bytes = std::vector<unsigned char>;

static vector<Bit> hex_to_bits_le(const string& hex, int bit_len, int party = PUBLIC)
{
    vector<Bit> bits;
    bits.reserve(bit_len);

    string clean = hex;
    if (clean.rfind("0x", 0) == 0 || clean.rfind("0X", 0) == 0)
        clean = clean.substr(2);

    while ((int)clean.size() * 4 < bit_len)
        clean = "0" + clean;

    auto hex_val = [](char c) -> int {
        if ('0' <= c && c <= '9') return c - '0';
        if ('a' <= c && c <= 'f') return c - 'a' + 10;
        if ('A' <= c && c <= 'F') return c - 'A' + 10;
        throw runtime_error("invalid hex");
    };

    for (int i = (int)clean.size() - 1; i >= 0; --i) {
        int v = hex_val(clean[i]);
        for (int b = 0; b < 4; ++b)
            bits.emplace_back((v >> b) & 1, party);
    }

    if ((int)bits.size() > bit_len)
        bits.resize(bit_len);

    return bits;
}

static string bits_le_to_hex(const vector<Bit>& bits, int reveal_party = PUBLIC)
{
    string s;
    s.reserve(bits.size());
    for (auto& b : bits)
        s.push_back(b.reveal<bool>(reveal_party) ? '1' : '0');

    while (s.size() % 4 != 0)
        s.push_back('0');

    string hex;
    hex.reserve(s.size() / 4);

    for (size_t i = 0; i < s.size(); i += 4) {
        int v = 0;
        for (int j = 0; j < 4; ++j)
            v |= (s[i + j] == '1' ? 1 : 0) << j;
        hex.push_back("0123456789abcdef"[v]);
    }

    reverse(hex.begin(), hex.end());
    return hex;
}

static Bytes mpz_to_fixed_bytes(const mpz_t src, size_t len)
{
    Bytes bytes(len, 0);
    size_t written = 0;
    mpz_export(bytes.data(), &written, 1, 1, 1, 0, src);

    if (written < len) {
        size_t pad = len - written;
        memmove(bytes.data() + pad, bytes.data(), written);
        memset(bytes.data(), 0, pad);
    } else if (written > len) {
        Bytes trimmed(bytes.end() - len, bytes.end());
        return trimmed;
    }

    return bytes;
}

static void bytes_to_mpz(const Bytes& bytes, mpz_t out)
{
    mpz_import(out, bytes.size(), 1, 1, 1, 0, bytes.data());
}

static Bytes aes256_ecb_encrypt_block_bristol(const Bytes& key, const Bytes& plaintext)
{
    if (key.size() != 32 || plaintext.size() != 16)
        throw runtime_error("invalid AES-256 input size");

    static const char* path =
        "/usr/local/include/emp-tool/circuits/files/bristol_fashion/aes_256.txt";

    FILE* fp = fopen(path, "r");
    if (!fp) {
        perror(path);
        throw runtime_error("failed to open aes256.txt");
    }
    fclose(fp);

    auto bytes_to_bits_le = [](const Bytes& in, int party = PUBLIC) {
        vector<Bit> bits;
        bits.reserve((int)in.size() * 8);
        for (int i = (int)in.size() - 1; i >= 0; --i) {
            for (int b = 0; b < 8; ++b)
                bits.emplace_back((in[i] >> b) & 1, party);
        }
        return bits;
    };

    auto bits_le_to_bytes = [](const vector<Bit>& bits, int reveal_party = PUBLIC) {
        string s;
        s.reserve(bits.size());
        for (auto& b : bits)
            s.push_back(b.reveal<bool>(reveal_party) ? '1' : '0');

        while (s.size() % 8 != 0)
            s.push_back('0');

        Bytes out(s.size() / 8, 0);
        for (size_t i = 0; i < out.size(); ++i) {
            unsigned char v = 0;
            for (int j = 0; j < 8; ++j)
                v |= (s[i * 8 + j] == '1' ? 1 : 0) << j;
            out[out.size() - 1 - i] = v;
        }
        return out;
    };

    vector<Bit> key_bits = bytes_to_bits_le(key, PUBLIC);
    vector<Bit> pt_bits  = bytes_to_bits_le(plaintext, PUBLIC);

    Integer in(256 + 128, 0, PUBLIC);
    Integer out(128, 0, PUBLIC);

    // 已验证 aes256.txt 输入顺序是 [key || plaintext]
    for (int i = 0; i < 256; ++i)
        in[i] = key_bits[i];
    for (int i = 0; i < 128; ++i)
        in[256 + i] = pt_bits[i];

    BristolFashion cf(path);
    cf.compute(out.bits.data(), in.bits.data());

    vector<Bit> ct_bits;
    ct_bits.reserve(128);
    for (int i = 0; i < 128; ++i)
        ct_bits.push_back(out[i]);

    return bits_le_to_bytes(ct_bits, PUBLIC);
}

static void encrypt_ctr(
    const mpz_t message_key,
    const mpz_t mac_key,
    const mpz_t nonce_counter,
    const mpz_t plaintext,
    mpz_t ciphertext_out,
    mpz_t mac_out)
{
    (void)mac_key; // 当前 demo 里先留空，不做 HMAC

    Bytes key_bytes   = mpz_to_fixed_bytes(message_key, 32);
    Bytes nonce_bytes = mpz_to_fixed_bytes(nonce_counter, 16);
    Bytes pt_bytes    = mpz_to_fixed_bytes(plaintext, 16);

    Bytes keystream = aes256_ecb_encrypt_block_bristol(key_bytes, nonce_bytes);

    Bytes ct_bytes(16, 0);
    for (size_t i = 0; i < 16; ++i)
        ct_bytes[i] = pt_bytes[i] ^ keystream[i];

    bytes_to_mpz(ct_bytes, ciphertext_out);
    mpz_set_ui(mac_out, 0);
}

static void decrypt_ctr(
    const mpz_t message_key,
    const mpz_t mac_key,
    const mpz_t nonce_counter,
    const mpz_t ciphertext,
    mpz_t plaintext_out,
    mpz_t mac_out)
{
    (void)mac_key; // 当前 demo 里先留空，不做 HMAC

    Bytes key_bytes   = mpz_to_fixed_bytes(message_key, 32);
    Bytes nonce_bytes = mpz_to_fixed_bytes(nonce_counter, 16);
    Bytes ct_bytes    = mpz_to_fixed_bytes(ciphertext, 16);

    Bytes keystream = aes256_ecb_encrypt_block_bristol(key_bytes, nonce_bytes);

    Bytes pt_bytes(16, 0);
    for (size_t i = 0; i < 16; ++i)
        pt_bytes[i] = ct_bytes[i] ^ keystream[i];

    bytes_to_mpz(pt_bytes, plaintext_out);
    mpz_set_ui(mac_out, 0);
}

static void test_aes_block()
{
    string key_hex =
        "000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f";
    string pt_hex =
        "00112233445566778899aabbccddeeff";

    vector<Bit> key_bits = hex_to_bits_le(key_hex, 256, PUBLIC);
    vector<Bit> pt_bits  = hex_to_bits_le(pt_hex, 128, PUBLIC);

    Integer in(256 + 128, 0, PUBLIC);
    Integer out(128, 0, PUBLIC);

    for (int i = 0; i < 256; ++i)
        in[i] = key_bits[i];
    for (int i = 0; i < 128; ++i)
        in[256 + i] = pt_bits[i];

    BristolFashion cf("/usr/local/include/emp-tool/circuits/files/bristol_fashion/aes_256.txt");
    cf.compute(out.bits.data(), in.bits.data());

    vector<Bit> ct_bits;
    ct_bits.reserve(128);
    for (int i = 0; i < 128; ++i)
        ct_bits.push_back(out[i]);

    string ct_hex = bits_le_to_hex(ct_bits, PUBLIC);

    cout << "key       = " << key_hex << endl;
    cout << "plaintext = " << pt_hex << endl;
    cout << "ciphertext= " << ct_hex << endl;
    cout << "expected  = 8ea2b7ca516745bfeafc49904b496089" << endl;
}

static void test()
{
    mpz_t key, mac_key, nonce, plaintext, ciphertext, decrypted, mac1, mac2;
    mpz_inits(key, mac_key, nonce, plaintext, ciphertext, decrypted, mac1, mac2, NULL);

    mpz_set_str(key, "218952c37acfe61ce9141ef4ddd65c6618ae2b18e67bcde781cd53a73fcddcda", 16);
    mpz_set_ui(mac_key, 0);
    mpz_set_str(nonce, "f1e1b6748e2283c78b91704a7aa98d34", 16);
    mpz_set_str(plaintext, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 16);

    encrypt_ctr(key, mac_key, nonce, plaintext, ciphertext, mac1);
    decrypt_ctr(key, mac_key, nonce, ciphertext, decrypted, mac2);

    gmp_printf("ctr key       = %064Zx\n", key);
    gmp_printf("ctr nonce     = %032Zx\n", nonce);
    gmp_printf("ctr plaintext = %032Zx\n", plaintext);
    gmp_printf("ctr ciphertext= %032Zx\n", ciphertext);
    gmp_printf("ctr decrypted = %032Zx\n", decrypted);
    gmp_printf("ctr mac enc   = %016Zx\n", mac1);
    gmp_printf("ctr mac dec   = %016Zx\n", mac2);

    if (mpz_cmp(plaintext, decrypted) == 0)
        cout << "CTR test passed" << endl;
    else
        cout << "CTR test failed" << endl;

    mpz_clears(key, mac_key, nonce, plaintext, ciphertext, decrypted, mac1, mac2, NULL);
}

int main()
{
    setup_plain_prot(false, "");

    test_aes_block();
    cout << "----" << endl;
    test();

    finalize_plain_prot();
    return 0;
}