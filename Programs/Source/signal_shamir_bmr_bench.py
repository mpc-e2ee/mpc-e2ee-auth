from circuit import sha256, Circuit


def hmac_sha256(key, message):
    block_size_bits = 64 * 8

    if len(key.v) > block_size_bits:
        key_hash_input = sbitvec.from_vec(reversed(key.reverse_bytes().v))
        key = sha256(key_hash_input).reverse_bytes()

    if len(key.v) < block_size_bits:
        assert len(key.v) % 8 == 0
        bit = sbits.get_type(1)
        key = sbitvec.from_vec(key.v + [bit(0)] * (block_size_bits - len(key.v)))

    ipad = key.bit_xor(sbitvec.from_hex("36" * 64))
    opad = key.bit_xor(sbitvec.from_hex("5C" * 64))

    inner_hash = sha256(
        sbitvec.from_vec(
            reversed(sbitvec.from_vec(ipad.v + message.v).reverse_bytes().v)
        )
    )
    inner_hash = sbitvec.from_vec(reversed(inner_hash.v))

    opad_hash = sha256(
        sbitvec.from_vec(list(reversed(opad.reverse_bytes().v)) + inner_hash.v)
    )

    return opad_hash.reverse_bytes()


def hkdf_extract(input_key_material, salt=None):
    if salt is None:
        salt = sbitvec.from_hex("00" * 32)
    return hmac_sha256(salt, input_key_material)


def hkdf_expand(pseudo_random_key, length=64):
    hash_len = 32
    blocks_needed = (length + hash_len - 1) // hash_len

    output_bits = sbitvec.from_vec([])
    prev = None
    for counter in range(1, blocks_needed + 1):
        counter_vec = sbitvec.from_hex("%02x" % counter)
        if prev is None:
            msg = counter_vec
        else:
            msg = sbitvec.from_vec(prev.v + counter_vec.v)
        prev = hmac_sha256(pseudo_random_key, msg)
        output_bits = sbitvec.from_vec(output_bits.v + prev.v)

    return sbitvec.from_vec(output_bits.v[:length * 8])


def hkdf_r(input_key_material, salt):
    ikm = input_key_material.reverse_bytes()
    salt = salt.reverse_bytes()
    prk = hkdf_extract(ikm, salt)
    outputs = hkdf_expand(prk, length=64)
    return (
        sbitvec.from_vec(outputs.v[:256]).reverse_bytes(),
        sbitvec.from_vec(outputs.v[256:]).reverse_bytes(),
    )


def hkdf_r_init_phase(ms):
    ikm = sbitvec.from_vec(
        ms[0].reverse_bytes().v
        + ms[1].reverse_bytes().v
        + ms[2].reverse_bytes().v
        + ms[3].reverse_bytes().v
    )
    prk = hkdf_extract(ikm, sbitvec.from_hex("00" * 32))
    outputs = hkdf_expand(prk, length=64)
    return (
        sbitvec.from_vec(outputs.v[:256]).reverse_bytes(),
        sbitvec.from_vec(outputs.v[256:]).reverse_bytes(),
    )


def hkdf_r_init_phase_2(ms0, rk0):
    ikm = sbitvec.from_vec(ms0.reverse_bytes().v + rk0.reverse_bytes().v)
    prk = hkdf_extract(ikm, sbitvec.from_hex("00" * 32))
    outputs = hkdf_expand(prk, length=64)
    return (
        sbitvec.from_vec(outputs.v[:256]).reverse_bytes(),
        sbitvec.from_vec(outputs.v[256:]).reverse_bytes(),
    )


def hkdf_m(ck):
    ck0 = ck.reverse_bytes()
    tmp = hmac_sha256(ck0, sbitvec.from_hex("01"))
    tmp = hkdf_extract(tmp, None)
    expanded = hkdf_expand(tmp, length=64)
    cipher_key = sbitvec.from_vec(expanded.v[:256]).reverse_bytes()
    mac_key = sbitvec.from_vec(expanded.v[256:]).reverse_bytes()
    ck1 = hmac_sha256(ck0, sbitvec.from_hex("00")).reverse_bytes()
    return ck1, cipher_key, mac_key


def xor_sbitvec(a, b):
    assert len(a.v) == len(b.v)
    return sbitvec.from_vec([x.bit_xor(y) for x, y in zip(a.v, b.v)])


def concat_vecs(values):
    return sbitvec.from_vec(sum((value.v for value in values), []))


def hmac_nonce_ciphertext(mac_key, nonce_counter, ciphertext_blocks):
    ciphertext = concat_vecs(ciphertext_blocks)
    mac_full = hmac_sha256(
        mac_key.reverse_bytes(),
        sbitvec.from_vec(nonce_counter.reverse_bytes().v + ciphertext.reverse_bytes().v),
    )
    return sbitvec.from_vec(mac_full.v[:64]).reverse_bytes()


def encrypt_cbc_blocks(message_key, mac_key, iv, plaintext_blocks):
    aes256 = Circuit("aes_256")
    ciphertext_blocks = []
    previous = iv
    for block in plaintext_blocks:
        encrypted = aes256(message_key, xor_sbitvec(block, previous))
        ciphertext_blocks.append(encrypted)
        previous = encrypted
    mac = hmac_nonce_ciphertext(mac_key, iv, ciphertext_blocks)
    return ciphertext_blocks, mac


def decrypt_cbc_blocks(message_key, mac_key, iv, ciphertext_blocks):
    aes256_decrypt = Circuit("aes_256_decrypt")
    plaintext_blocks = []
    previous = iv
    for block in ciphertext_blocks:
        plaintext_blocks.append(
            xor_sbitvec(aes256_decrypt(message_key, block), previous)
        )
        previous = block
    mac = hmac_nonce_ciphertext(mac_key, iv, ciphertext_blocks)
    return plaintext_blocks, mac


def word256(value):
    return sbitvec.from_hex("%064x" % value)


def word128(value):
    return sbitvec.from_hex("%032x" % value)


def consume(label, values):
    acc = sint(0)
    for value in values:
        acc += sint(value)
    print_ln("%s checksum %s", label, acc.reveal())


def consume_blocks(label, blocks, mac=None):
    values = list(blocks)
    if mac is not None:
        values.append(mac)
    consume(label, values)


def print_phase(label):
    print_ln("phase: %s", label)


rounds = 1
if len(program.args) > 1:
    rounds = int(program.args[1])

print_ln("signal_shamir_bmr_bench full-flow rounds=%s", rounds)

ec_inputs = {}
try:
    exec(open("Programs/Source/signal_ec_inputs.py").read(), ec_inputs)
except FileNotFoundError:
    pass

# These stand in for EC/DH outputs produced by the Shamir field protocol or a
# C++ EC frontend. The BMR program starts at the same boundary as the old EMP
# layer: 256-bit DH x-coordinates enter HKDF/AES/HMAC circuits.
client_server_ms_values = ec_inputs.get("client_server_ms", [
    0x101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F,
    0x303132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F,
    0x505152535455565758595A5B5C5D5E5F606162636465666768696A6B6C6D6E6F,
    0x707172737475767778797A7B7C7D7E7F808182838485868788898A8B8C8D8E8F,
])
client_server_ms = [word256(x) for x in client_server_ms_values]
initial_rachet_dh = word256(ec_inputs.get(
    "initial_ratchet_dh",
    0x909192939495969798999A9B9C9D9E9FA0A1A2A3A4A5A6A7A8A9AAABACADAEAF,
))
client_ratchet_dh = word256(ec_inputs.get(
    "client_ratchet_dh",
    0xA0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF,
))
server_ratchet_dh = word256(ec_inputs.get(
    "server_ratchet_dh",
    0xB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBFC0C1C2C3C4C5C6C7C8C9CACBCCCDCECF,
))

client_plaintexts = [word128(x) for x in ec_inputs.get("client_plaintexts", [
    0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,
    0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB,
])]
server_plaintexts = [word128(x) for x in ec_inputs.get("server_plaintexts", [
    0x11111111111111111111111111111111,
    0x22222222222222222222222222222222,
])]
client_nonces = [word128(x) for x in ec_inputs.get("client_nonces", [
    0x00000000000000000000000000000001,
    0x00000000000000000000000000000002,
])]
server_nonces = [word128(x) for x in ec_inputs.get("server_nonces", [
    0x00000000000000000000000000000011,
    0x00000000000000000000000000000012,
])]
server_bundle_words = [word256(x) for x in ec_inputs.get("server_bundle_words", [
    0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20,
    0x2122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40,
    0x4142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F60,
])]
client_bundle_words = [word256(x) for x in ec_inputs.get("client_bundle_words", [
    0x6162636465666768696A6B6C6D6E6F707172737475767778797A7B7C7D7E7F80,
    0x8182838485868788898A8B8C8D8E8F909192939495969798999A9B9C9D9E9FA0,
    0xA1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBFC0,
])]
# 1. Register: client and the three Shamir parties agree on public bundles.
# EC key generation and ECDSA prekey signatures can be produced by C++/field
# code; the BMR benchmark accounts for hashing/packing the registered bundles.
print_phase("register")
start_timer(100)
server_bundle_digest = sha256(concat_vecs(server_bundle_words))
client_bundle_digest = sha256(concat_vecs(client_bundle_words))
registration_transcript = sha256(concat_vecs([server_bundle_digest, client_bundle_digest]))
stop_timer(100)
consume("register", [server_bundle_digest, client_bundle_digest, registration_transcript])

# 2. Session setup: client send_hello() and server recv_hello().
print_phase("session setup")
start_timer(101)
client_rk0, client_ck0_aux = hkdf_r_init_phase(client_server_ms)
client_rk, client_ck0 = hkdf_r_init_phase_2(initial_rachet_dh, client_rk0)
client_ck, client_mk, client_mac_key = hkdf_m(client_ck0)

server_rk0, server_ck0_aux = hkdf_r_init_phase(client_server_ms)
server_rk, server_ck0 = hkdf_r_init_phase_2(initial_rachet_dh, server_rk0)
server_ck, server_mk, server_mac_key = hkdf_m(server_ck0)
stop_timer(101)
consume("session setup client", [client_rk, client_ck, client_mk, client_mac_key, client_ck0_aux])
consume("session setup server", [server_rk, server_ck, server_mk, server_mac_key, server_ck0_aux])

# 3. Asymmetric ratchet update: client sends first, server refreshes on receive.
print_phase("asymmetric ratchet update")
start_timer(102)
client_rk, client_ck0 = hkdf_r(client_ratchet_dh, client_rk)
client_ck, client_mk, client_mac_key = hkdf_m(client_ck0)
server_rk, server_ck0 = hkdf_r(client_ratchet_dh, server_rk)
server_ck, server_mk, server_mac_key = hkdf_m(server_ck0)
stop_timer(102)
consume("asymmetric ratchet client", [client_rk, client_ck, client_mk, client_mac_key])
consume("asymmetric ratchet server", [server_rk, server_ck, server_mk, server_mac_key])

# 4. Symmetric ratchet update: client -> server messages.
print_phase("symmetric ratchet update")
for i in range(rounds):
    start_timer(103)
    client_ct, client_mac = encrypt_cbc_blocks(
        client_mk, client_mac_key, client_nonces[i % 2], [client_plaintexts[i % 2]]
    )
    server_pt, server_mac = decrypt_cbc_blocks(
        server_mk, server_mac_key, client_nonces[i % 2], client_ct
    )
    client_ck, client_mk, client_mac_key = hkdf_m(client_ck)
    server_ck, server_mk, server_mac_key = hkdf_m(server_ck)
    stop_timer(103)
    consume_blocks("client to server ciphertext", client_ct, client_mac)
    consume_blocks("server decrypted plaintext", server_pt, server_mac)

# Server starts sending: refresh server-side asymmetric ratchet, client refreshes
# on receive. This is still part of the native three-party protocol; there is no
# auxiliary party.
print_phase("server asymmetric ratchet update")
start_timer(104)
server_rk, server_ck0 = hkdf_r(server_ratchet_dh, server_rk)
server_ck, server_mk, server_mac_key = hkdf_m(server_ck0)
client_rk, client_ck0 = hkdf_r(server_ratchet_dh, client_rk)
client_ck, client_mk, client_mac_key = hkdf_m(client_ck0)
stop_timer(104)
consume("server asymmetric ratchet server", [server_rk, server_ck, server_mk, server_mac_key])
consume("server asymmetric ratchet client", [client_rk, client_ck, client_mk, client_mac_key])

# Server -> client messages and symmetric ratchet update.
print_phase("server to client symmetric ratchet update")
for i in range(rounds):
    start_timer(105)
    server_ct, server_mac = encrypt_cbc_blocks(
        server_mk, server_mac_key, server_nonces[i % 2], [server_plaintexts[i % 2]]
    )
    client_pt, client_mac = decrypt_cbc_blocks(
        client_mk, client_mac_key, server_nonces[i % 2], server_ct
    )
    server_ck, server_mk, server_mac_key = hkdf_m(server_ck)
    client_ck, client_mk, client_mac_key = hkdf_m(client_ck)
    stop_timer(105)
    consume_blocks("server to client ciphertext", server_ct, server_mac)
    consume_blocks("client decrypted plaintext", client_pt, client_mac)

print_phase("complete")
