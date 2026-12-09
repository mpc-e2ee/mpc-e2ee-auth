from circuit import sha256

def hmac_sha256(key, message):
    block_size = 64
    block_size_bits = block_size * 8

    if len(key.v) > block_size_bits:
        key_hash_input = sbitvec.from_vec(reversed(key.reverse_bytes().v))
        key = sha256(key_hash_input)
        key = sbitvec.from_vec(key.reverse_bytes().v)
    if len(key.v) < block_size_bits:
        sbn = sbits.get_type(1)
        padding = [sbn(0)] * (block_size_bits - len(key.v))
        key = sbitvec.from_vec(key.v + padding)

    ipad = key.bit_xor(sbitvec.from_hex("36" * 64))
    opad = key.bit_xor(sbitvec.from_hex("5C" * 64))

    for x in message.v:
        print_ln_if(get_player_id() == 0, "message %s", x.reveal())

    input_inner_hash = sbitvec.from_vec(reversed(sbitvec.from_vec(ipad.v + message.v).reverse_bytes().v))
    for x in input_inner_hash.v:
        print_ln_if(get_player_id() == 0, "input inner hash %s", x.reveal())
        
    inner_hash = sha256(sbitvec.from_vec(reversed(sbitvec.from_vec(ipad.v + message.v).reverse_bytes().v)))

    inner_hash = sbitvec.from_vec(reversed(inner_hash.v))
    opad_hash = sha256(sbitvec.from_vec(sbitvec.from_vec(reversed(opad.reverse_bytes().v)).v + inner_hash.v))

    # for x in opad_hash.v:
    #     print_ln("opad hash %s", x.reveal())

    return opad_hash

def hkdf_extract(salt, input_key_material):
    if salt is None:
        salt = sbitvec.from_hex("00" * 32)
    return hmac_sha256(salt, input_key_material)

def hkdf_expand(pseudo_random_key, info=None, length=32):
    hash_len = 32
    length = int(length)
    if length < 0:
        raise Exception("length must be non-negative")
    if length > 255 * hash_len:
        raise Exception(
            "Cannot expand to more than 255 * %d = %d bytes using SHA-256"
            % (hash_len, 255 * hash_len)
        )

    if info is None:
        info = sbitvec.from_vec([])
    else:
        assert isinstance(info, sbitvec), "info must be a sbitvec or None"

    blocks_needed = (length + hash_len - 1) // hash_len

    pseudo_random_key = pseudo_random_key.reverse_bytes()
    output_bits = sbitvec.from_vec([])
    prev = None
    for counter in range(1, blocks_needed + 1):
        counter_vec = sbitvec.from_hex("%02x" % counter)
        if prev is None:
            msg = sbitvec.from_vec(info.v + counter_vec.v)
        else:
            prev = prev.reverse_bytes()
            msg = sbitvec.from_vec(prev.v + info.v + counter_vec.v)
        prev = hmac_sha256(pseudo_random_key, msg)

        output_bits = sbitvec.from_vec(prev.v + output_bits.v)

    for x in output_bits.v:
        print_ln_if(get_player_id() == 0, "output bits %s", x.reveal())

    return output_bits.reverse_bytes()

class Hkdf(object):
    def __init__(self, salt, input_key_material):
        self._prk = hkdf_extract(salt, input_key_material)

    def expand(self, info=None, length=32):
        return hkdf_expand(self._prk, info, length)

# hk = Hkdf(salt=None, input_key_material=sbitvec.from_hex("12" * 32))
salt = sbitvec.from_hex("3a4de8a341ba3db082ab5aa0d845186a73682072603c409dfb3302d6df29a37b")
ikm = sbitvec.from_hex("0dbbfaca408342edbdb6e1ec13d30045266b6dc2c0422efdf6f1433988a058b0")

for x in ikm.v:
    print_ln("IKM %s", x.reveal())
for x in salt.v:
    print_ln("salt %s", x.reveal())

hk = Hkdf(salt=salt, input_key_material=ikm)
# hk._prk.reveal().print_reg()
ck = hk.expand(info=None, length=128)
ck.reveal_print_hex()
