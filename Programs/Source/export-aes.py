from circuit import sha256, Circuit

def _to_256_bits(x):
    """Decompose field element (< 2^255) into 255 bits, pad to 256 bits."""
    bits = sbitvec(x, length=255)
    sbn = sbits.get_type(1)
    return sbitvec.from_vec(bits.v + [sbn(0)])

def _compose_256(bits_le):
    """Compose 256 bits (little-endian) into sint (field element mod p).
    Splits into two 128-bit halves to avoid edabit bit-length restriction."""
    low = [sint.conv(b) for b in bits_le[:128]]
    high = [sint.conv(b) for b in bits_le[128:256]]
    return sint.bit_compose(low) + sint.bit_compose(high) * (2**128)

# input: external forward order, internal reverse order
# circuit input: all reverse bytes; circuit output: all reverse bytes

def hmac_sha256(key, message):
    block_size = 64
    block_size_bits = block_size * 8

    if len(key.v) > block_size_bits:
        key_hash_input = sbitvec.from_vec(reversed(key.reverse_bytes().v))
        key = sha256(key_hash_input).reverse_bytes()

    if len(key.v) < block_size_bits:
        assert len(key.v) % 8 == 0
        sbn = sbits.get_type(1)
        padding = [sbn(0)] * (block_size_bits - len(key.v))
        key = sbitvec.from_vec(key.v + padding)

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


def hkdf_expand(pseudo_random_key, info=None, length=64):
    hash_len = 32

    if info is None:
        info = sbitvec.from_vec([])
    else:
        assert False, "info must be None"

    blocks_needed = (length + hash_len - 1) // hash_len

    output_bits = sbitvec.from_vec([])
    prev = None

    for counter in range(1, blocks_needed + 1):
        counter_vec = sbitvec.from_hex("%02x" % counter)

        if prev is None:
            msg = sbitvec.from_vec(info.v + counter_vec.v)
        else:
            msg = sbitvec.from_vec(prev.v + info.v + counter_vec.v)

        prev = hmac_sha256(pseudo_random_key, msg)
        output_bits = sbitvec.from_vec(output_bits.v + prev.v)

    return sbitvec.from_vec(output_bits.v[:length * 8])

def hkdf_r(x, res):
    ikm = _to_256_bits(x[0]).reverse_bytes()
    salt = _to_256_bits(x[1]).reverse_bytes()

    prk = hkdf_extract(ikm, salt)
    outputs = hkdf_expand(prk, length=64)

    res[0] = _compose_256(sbitvec.from_vec(outputs.v[:256]).reverse_bytes().v)
    res[1] = _compose_256(sbitvec.from_vec(outputs.v[256:]).reverse_bytes().v)

def encrypt_raw(message_key, mac_key, plaintext):
    aes256 = Circuit('aes_256')
    ciphertext = aes256(message_key, plaintext)

    mac_full = hmac_sha256(mac_key.reverse_bytes(), ciphertext.reverse_bytes())
    mac = sbitvec.from_vec(mac_full.v[:64]).reverse_bytes()

    return ciphertext, mac

def xor_sbitvec(a, b):
    assert len(a.v) == len(b.v)
    return sbitvec.from_vec([x.bit_xor(y) for x, y in zip(a.v, b.v)])

def encrypt_cbc_raw(message_key, mac_key, iv, plaintext):
    aes256 = Circuit('aes_256')
    ciphertext = aes256(message_key, xor_sbitvec(plaintext, iv))
    mac_full = hmac_sha256(
        mac_key.reverse_bytes(),
        sbitvec.from_vec(iv.reverse_bytes().v + ciphertext.reverse_bytes().v)
    )
    mac = sbitvec.from_vec(mac_full.v[:64]).reverse_bytes()
    return ciphertext, mac

def decrypt_cbc_raw(message_key, mac_key, iv, ciphertext):
    aes256_decrypt = Circuit('aes_256_decrypt')
    plaintext = xor_sbitvec(aes256_decrypt(message_key, ciphertext), iv)

    mac_full = hmac_sha256(
        mac_key.reverse_bytes(),
        sbitvec.from_vec(iv.reverse_bytes().v + ciphertext.reverse_bytes().v)
    )
    mac = sbitvec.from_vec(mac_full.v[:64]).reverse_bytes()

    return plaintext, mac

@export
def encrypt(x, res):
    message_key = _to_256_bits(x[0])
    mac_key = _to_256_bits(x[1])
    plaintext = sbitvec(x[2], length=128)

    ciphertext, mac = encrypt_raw(message_key, mac_key, plaintext)

    res[0] = sint(ciphertext)
    res[1] = sint(mac)

@export
def encrypt_cbc(x, res):
    message_key = _to_256_bits(x[0])
    mac_key = _to_256_bits(x[1])
    iv = sbitvec(x[2], length=128)
    plaintext = sbitvec(x[3], length=128)

    ciphertext, mac = encrypt_cbc_raw(message_key, mac_key, iv, plaintext)

    res[0] = sint(ciphertext)
    res[1] = sint(mac)

@export
def decrypt_cbc(x, res):
    message_key = _to_256_bits(x[0])
    mac_key = _to_256_bits(x[1])
    iv = sbitvec(x[2], length=128)
    ciphertext = sbitvec(x[3], length=128)

    plaintext, mac = decrypt_cbc_raw(message_key, mac_key, iv, ciphertext)

    res[0] = sint(plaintext)
    res[1] = sint(mac)
    
encrypt(sint.Array(3), sint.Array(2))
encrypt_cbc(sint.Array(4), sint.Array(2))
decrypt_cbc(sint.Array(4), sint.Array(2))
