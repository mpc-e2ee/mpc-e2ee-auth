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

@export
def hkdf_m(x, res):

    ck_0 = _to_256_bits(x[0]).reverse_bytes()

    tmp = hmac_sha256(ck_0, sbitvec.from_hex("01"))
    tmp = hkdf_extract(tmp, None)
    expanded = hkdf_expand(tmp, length=64)

    cipher_key = sbitvec.from_vec(expanded.v[:256]).reverse_bytes()
    mac_key = sbitvec.from_vec(expanded.v[256:]).reverse_bytes()

    ck_1 = hmac_sha256(ck_0, sbitvec.from_hex("00")).reverse_bytes()

    res[0] = _compose_256(ck_1.v)
    res[1] = _compose_256(cipher_key.v)
    res[2] = _compose_256(mac_key.v)

hkdf_m(sint.Array(1), sint.Array(3))