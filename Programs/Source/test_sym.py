from circuit import sha256, Circuit
'''
    sbitvec.from_hex("xxx", reverse=True)  use sbitvec.reveal_print_hex() to print in hex format
'''

DEBUG_MODE = True

def hmac_sha256(key, message):
    '''
    SHA-256 output reversed number, eg. 0b110001  -> 0b100011
    '''
    block_size = 64
    block_size_bits = block_size * 8

    if len(key.v) > block_size_bits:
        key_hash_input = sbitvec.from_vec(reversed(key.reverse_bytes().v))
        key = sha256(key_hash_input).reverse_bytes()
    if len(key.v) < block_size_bits:
        assert len(key.v) % 8 == 0, "key length must be a multiple of 8 bits"
        sbn = sbits.get_type(1)
        padding = [sbn(0)] * (block_size_bits - len(key.v))
        key = sbitvec.from_vec(key.v + padding)

    ipad = key.bit_xor(sbitvec.from_hex("36" * 64))
    opad = key.bit_xor(sbitvec.from_hex("5C" * 64))

    inner_hash = sha256(sbitvec.from_vec(reversed(sbitvec.from_vec(ipad.v + message.v).reverse_bytes().v)))
    inner_hash = sbitvec.from_vec(reversed(inner_hash.v))
    opad_hash = sha256(sbitvec.from_vec(list(reversed(opad.reverse_bytes().v)) + inner_hash.v))
    return opad_hash.reverse_bytes()

def hkdf_extract(input_key_material, salt=None):
    if salt is None:
        salt = sbitvec.from_hex("00" * 32)
    return hmac_sha256(salt, input_key_material)

def hkdf_expand(pseudo_random_key, info=None, length=32):
    hash_len = 32
    if info is None:
        info = sbitvec.from_vec([])
    else:
        # assert isinstance(info, sbitvec), "info must be a sbitvec or None"
        assert False, "info must be None"

    blocks_needed = (length + hash_len - 1) // hash_len

    output_bits = sbitvec.from_vec([])
    prev = None
    for counter in range(1, blocks_needed + 1):
        counter_vec = sbitvec.from_hex("%02x" % counter)
        if prev is None:
            msg = sbitvec.from_vec(info.v + counter_vec.v)
        else:
            # note: only msg support concatenation(+) directly
            msg = sbitvec.from_vec(prev.v + info.v + counter_vec.v)
        prev = hmac_sha256(pseudo_random_key, msg)
        output_bits = sbitvec.from_vec(output_bits.v + prev.v)

    return output_bits

class Hkdf():
    def __init__(self, input_key_material, salt=None):
        self._prk = hkdf_extract(input_key_material, salt)

    def expand(self, info=None, length=64):
        return hkdf_expand(self._prk, info, length)

class ChainKey():
    def __init__(self, chain_key):
        self.key = chain_key

    def next_chain_key(self):
        self.key = hmac_sha256(self.key, sbitvec.from_hex("02"))
    
def encrypt(message_key, mac_key, plaintext):
    message_key = message_key.reverse_bytes()
    plaintext = plaintext.reverse_bytes()
    aes256 = Circuit('aes_256')
    ciphertext = aes256(message_key, plaintext).reverse_bytes()
    mac = sbitvec.from_vec(hmac_sha256(mac_key, ciphertext).v[:64])
    hmac_sha256(mac_key, ciphertext).reverse_bytes().reveal_print_hex()
    ciphertext = sbitvec.from_vec(ciphertext.v + mac.v)
    return ciphertext

class MessageState():
    def __init__(self, chain_key, client_sockets):
        self.chain_key = chain_key
        self.client_sockets = client_sockets
    
    def get_message_key(self):
        message_hash = hmac_sha256(self.chain_key.key, sbitvec.from_hex("01"))
        kdf_res =  Hkdf(input_key_material=message_hash).expand()
        message_key = sbitvec.from_vec(kdf_res.v[:256])
        mac_key = sbitvec.from_vec(kdf_res.v[256:])
        return message_key, mac_key

    def send_message(self, plaintext):
        message_key, mac_key = self.get_message_key()
        
        if DEBUG_MODE:
            print_ln("message key")
            message_key.reveal_print_hex()
            print_ln("mac key")
            mac_key.reveal_print_hex()
            print_ln("chain key")
            self.chain_key.key.reveal_print_hex()

        self.chain_key.next_chain_key()

        ciphertext = encrypt(message_key, mac_key, plaintext)

        if DEBUG_MODE:
            print_ln("ciphertext")
            ciphertext.reveal_print_hex()

        ciphertext = sbitvec.from_vec(reversed(ciphertext.reverse_bytes().v))
        ciphertext_bits = list(sint(ciphertext.v))
        sint.reveal_to_clients(self.client_sockets, ciphertext_bits)

def main():
    listen_for_clients(15000)
    client_id = accept_client_connection(15000)
    client_sockets = Array(1, regint)
    client_sockets[0] = client_id
    
    ck = ChainKey(sbitvec.from_hex("29fffab8c79bcb794a4453e3bb27f06b46d7dc4bbb39bcde52b385398fb0a29e"))
    mstate = MessageState(ck, client_sockets)

    plaintext_1 = sbitvec.from_hex("6bc1bee22e409f96e93d7e117393172a")
    plaintext_2 = sbitvec.from_hex("ae2d8a571e03ac9c9eb76fac45af8e51")
    plaintext_3 = sbitvec.from_hex("30c81c46a35cebdbbdceea413e853de7")

    mstate.send_message(plaintext_1)
    mstate.send_message(plaintext_2)
    mstate.send_message(plaintext_3)

main()


# ck = ChainKey(sbitvec.from_hex("29fffab8c79bcb794a4453e3bb27f06b46d7dc4bbb39bcde52b385398fb0a29e"))
# mk = message_key(ck.key)
# mk.reveal_print_hex()
# mk = sbitvec.from_hex("2b7e151628aed2a6abf7158809cf4f3c")
# plaintext = sbitvec.from_hex("6bc1bee22e409f96e93d7e117393172a")
# encrypt(mk, plaintext).reveal_print_hex()