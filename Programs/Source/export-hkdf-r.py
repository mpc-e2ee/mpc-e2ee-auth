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
def hkdf_r(x, res):

    ikm = _to_256_bits(x[0]).reverse_bytes()
    salt = _to_256_bits(x[1]).reverse_bytes()

    prk = hkdf_extract(ikm, salt)
    outputs = hkdf_expand(prk, length=64)

    # for i in range(2):
    #     res[i] = sint.bit_compose(list(outputs.v[256 * i: 256 * (i + 1)]))
    res[0] = _compose_256(sbitvec.from_vec(outputs.v[:256]).reverse_bytes().v)
    res[1] = _compose_256(sbitvec.from_vec(outputs.v[256:]).reverse_bytes().v)

@export
def hkdf_r_init_phase(x, res):
    ms_1 = _to_256_bits(x[0]).reverse_bytes()
    ms_2 = _to_256_bits(x[1]).reverse_bytes()
    ms_3 = _to_256_bits(x[2]).reverse_bytes()
    ms_4 = _to_256_bits(x[3]).reverse_bytes()
    ms = sbitvec.from_vec(ms_1.v + ms_2.v + ms_3.v + ms_4.v)
    salt = sbitvec.from_hex("00" * 32)
    prk = hkdf_extract(ms, salt)
    outputs = hkdf_expand(prk, length=64)
    res[0] = _compose_256(sbitvec.from_vec(outputs.v[:256]).reverse_bytes().v)
    res[1] = _compose_256(sbitvec.from_vec(outputs.v[256:]).reverse_bytes().v)

@export
def hkdf_r_init_phase_2(x, res):
    ms_1 = _to_256_bits(x[0]).reverse_bytes()
    ms_2 = _to_256_bits(x[1]).reverse_bytes()
    ms = sbitvec.from_vec(ms_1.v + ms_2.v)
    salt = sbitvec.from_hex("00" * 32)
    prk = hkdf_extract(ms, salt)
    outputs = hkdf_expand(prk, length=64)
    res[0] = _compose_256(sbitvec.from_vec(outputs.v[:256]).reverse_bytes().v)
    res[1] = _compose_256(sbitvec.from_vec(outputs.v[256:]).reverse_bytes().v)

hkdf_r(sint.Array(2), sint.Array(2))
hkdf_r_init_phase(sint.Array(4), sint.Array(2))
hkdf_r_init_phase_2(sint.Array(2), sint.Array(2))