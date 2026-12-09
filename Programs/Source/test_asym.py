
'''
    sbitvec.from_hex("xxx", reverse=True)  use sbitvec.reveal_print_hex() to print in hex format
'''

from circuit import sha256, Circuit
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization
import time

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

def write_byte_str_to_file(byte_str, file_idx):
    file_path = f'/home/user/code/MP-SPDZ/Player-Data/Input-P{file_idx}-0'
    with open(file_path, 'a', encoding='utf-8') as f:
        for b in byte_str:
            f.write(str(b) + ' ')
        f.write('\n')

def read_byte_str_from_file(file_idx, line=1):
    file_path = f'/home/user/code/MP-SPDZ/Player-Data/Input-P{file_idx}-0'
    assert line >= 1, 'line must be >= 1'
    with open(file_path, 'r', encoding='utf-8') as f:
        for current_line, line_info in enumerate(f, start=1):
            if current_line == line:
                byte_str = line_info.strip().split()
                return bytes([int(b) for b in byte_str])
    raise ValueError(f'line {line} not found in {file_path}')

def generate_x25519_key_pair(player_idx=0):
    partner_rchk = X25519PrivateKey.generate()
    partner_rchpk = partner_rchk.public_key()
    print("partner rchpk:", partner_rchpk.public_bytes_raw().hex())
    print("partner rchk:", partner_rchk.private_bytes_raw().hex())

    file_path = f'/home/user/code/MP-SPDZ/Player-Data/Input-P{player_idx}-0'
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('0\n')

    write_byte_str_to_file(partner_rchpk.public_bytes_raw(), player_idx)
    write_byte_str_to_file(partner_rchk.private_bytes_raw(), player_idx)
    pk = read_byte_str_from_file(player_idx, line=2).hex()
    print("read byte str:", pk)
    k = read_byte_str_from_file(player_idx, line=3).hex()
    print("read byte str 2:", k)

def set_shared_key_generation_status(player_idx=0):
    file_path = f'/home/user/code/MP-SPDZ/Player-Data/Input-P{player_idx}-0'
    with open(file_path, 'r', encoding='utf-8') as f:
        lines = f.read().splitlines()

    if not lines:
        lines = ['1']
    else:
        status = lines[0].strip()
        if status == '0':
            lines[0] = '1'
        elif status != '1':
            raise ValueError(f'unexpected status in first line: {status!r}')

    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')

def check_shared_key_generation_status(player_idx=0):
    file_path = f'/home/user/code/MP-SPDZ/Player-Data/Input-P{player_idx}-0'
    while True:
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                status = f.readline().strip()
        except FileNotFoundError:
            time.sleep(0.1)
            continue

        if status == '0':
            return True

        time.sleep(0.1)

def test_shard_key():
    server_0_public_key = read_byte_str_from_file(0, line=2)
    server_1_public_key = read_byte_str_from_file(1, line=2)
    server_2_public_key = read_byte_str_from_file(2, line=2)
    print("server 0 public key:", server_0_public_key.hex())
    print("server 1 public key:", server_1_public_key.hex())
    print("server 2 public key:", server_2_public_key.hex())
    # server_public_key = 
    print("server public key (xor):", server_public_key.hex())
    
    client_private_key = read_byte_str_from_file(3, line=3)
    print("client private key:", client_private_key.hex())

    shared_key = X25519PrivateKey.from_private_bytes(client_private_key).exchange(X25519PublicKey.from_public_bytes(server_public_key))
    print("shared key:", shared_key.hex())


def test_asym():
    # generate_x25519_key_pair(3)
    
    # listen_for_clients(15000)
    # client_id = accept_client_connection(15000)

    # info = personal.read_int_from_socket(get_player_id()._v, client_id, 32)
    # regint_info = [x.to_regint() for x in info._v]
    # for x in regint_info:
    #     x.binary_output()
    
    # @if_(get_player_id()._v == 0)
    # def _():
    #     set_shared_key_generation_status(0)
    # @if_(get_player_id()._v == 1)
    # def _():
    #     set_shared_key_generation_status(1)
    # @if_(get_player_id()._v == 2)
    # def _():
    #     set_shared_key_generation_status(2)

    # @if_(get_player_id()._v == 0)
    # def _():
    #     check_shared_key_generation_status(0)
    # @if_(get_player_id()._v == 1)
    # def _():
    #     check_shared_key_generation_status(1)
    # @if_(get_player_id()._v == 2)
    # def _():
    #     check_shared_key_generation_status(2)

    server_0_key_share = read_byte_str_from_file(0, line=4)
    server_1_key_share = read_byte_str_from_file(1, line=4)
    server_2_key_share = read_byte_str_from_file(2, line=4)

    print("server 0 key share:", server_0_key_share.hex())
    print("server 1 key share:", server_1_key_share.hex())
    print("server 2 key share:", server_2_key_share.hex())

    print("bit-sum (xor, hex):", bit_sum.hex())

    test_shard_key()





def test_sym():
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

test_asym()

