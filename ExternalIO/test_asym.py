#!/usr/bin/python3
import sys, random
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
sys.path.insert(0, 'ExternalIO')
from client import *
from hkdf import Hkdf
import hmac, hashlib

DEBUG_MODE = True

class ChainKey:
    def __init__(self, chain_key):
        self.key = chain_key

    def next_chain_key(self):
        self.key = hmac.new(
            self.key, 
            msg=b'\x02', 
            digestmod=hashlib.sha256
        ).digest()

class MessageState():
    def __init__(self, chain_key, client):
        self.chain_key = chain_key
        self.client = client

    def get_message_key(self):
        message_hash = hmac.new(self.chain_key.key, msg=b'\x01', digestmod=hashlib.sha256).digest()
        key = Hkdf(input_key_material=message_hash, salt=b'\x00' * 32).expand(length=64)
        message_key = key[:32]
        mac_key = key[32:]
        return message_key, mac_key

    def rec_message(self):
        ctext_bits = self.client.receive_outputs(192)
        
        if DEBUG_MODE:
            bits = ''.join(str(v & 1) for v in ctext_bits)
            cipher_hex = hex(int(bits, 2))[2:].zfill(len(bits) // 4)
            print('ciphertext:', cipher_hex)

        bits = ''.join(str(v & 1) for v in ctext_bits)
        byte_len = (len(bits) + 7) // 8
        ctext = int(bits, 2).to_bytes(byte_len, byteorder='big')

        message_key, mac_key = self.get_message_key()
        self.chain_key.next_chain_key()
        
        ctext, mac = ctext[:16], ctext[16:]
        expected_mac = hmac.new(mac_key, msg=ctext, digestmod=hashlib.sha256).digest()[:len(mac)]

        if DEBUG_MODE:
            print('ciphertext:', ctext.hex())
            print('message key:', message_key.hex())
            print('mac key:', mac_key.hex())
            print('chain key:', self.chain_key.key.hex())
            print('received mac:', mac.hex())
            print('expected mac:', expected_mac.hex())

        assert mac == expected_mac, "MAC verification failed"

        ptext = AES.new(message_key, AES.MODE_ECB).decrypt(ctext)

        if DEBUG_MODE:
            print('decrypted:', ptext.hex())
        return ptext

def test(a, b):
    assert a == b, f"{a.hex()} != {b.hex()}"


def read_client_public_key(file_path='/home/user/code/MP-SPDZ/Player-Data/client', line_no=2):
    assert line_no >= 1, 'line_no must be >= 1'
    with open(file_path, 'r', encoding='utf-8') as f:
        for current_line_no, line in enumerate(f, start=1):
            if current_line_no == line_no:
                raw = line.strip()
                if not raw:
                    raise ValueError(f'line {line_no} is empty in {file_path}')

                # Support either hex encoding or space-separated decimal bytes.
                if ' ' in raw:
                    key_bytes = bytes(int(x) for x in raw.split())
                else:
                    key_bytes = bytes.fromhex(raw)

                if len(key_bytes) != 32:
                    raise ValueError(f'X25519 public key must be 32 bytes, got {len(key_bytes)}')
                return X25519PublicKey.from_public_bytes(key_bytes)

    raise ValueError(f'line {line_no} not found in {file_path}')


def send_client_public_key_to_server(party, file_path='/home/user/code/MP-SPDZ/Player-Data/client', line_no=2):
    client_public_key = read_client_public_key(file_path=file_path, line_no=line_no)
    key_bytes = client_public_key.public_bytes_raw()
    client = Client(['localhost'] * 3, 15000, 0)
    client.send_public_inputs(int(b) for b in key_bytes)
    # for i in range(32):
        # client.send_public_inputs(1)

    if DEBUG_MODE:
        print('client public key:', key_bytes.hex())
        print(f'sent {len(key_bytes)} public-key bytes to server as public inputs')

def test_asym(party=0):
    # client = Client(['localhost'] * 3, 15000, 0)
    send_client_public_key_to_server(party)

def test_sym():
    ck = 0x29fffab8c79bcb794a4453e3bb27f06b46d7dc4bbb39bcde52b385398fb0a29e
    ck = ChainKey(ck.to_bytes(32, byteorder='big'))
    client = Client(['localhost'] * 3, 15000, 0)

    mstate = MessageState(ck, client)
    test(mstate.rec_message(), bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"))
    test(mstate.rec_message(), bytes.fromhex("ae2d8a571e03ac9c9eb76fac45af8e51"))
    test(mstate.rec_message(), bytes.fromhex("30c81c46a35cebdbbdceea413e853de7"))

# x = client.receive_outputs(128)
# bits = ''.join(str(v & 1) for v in x)
# cipher_hex = hex(int(bits, 2))[2:].zfill(len(bits) // 4)
# print('ciphertext:', cipher_hex)

# key_bytes = mk.to_bytes(16, byteorder='big')
# cipher_bytes = int(cipher_hex, 16).to_bytes(16, byteorder='big')
# plain_bytes = AES.new(key_bytes, AES.MODE_ECB).decrypt(cipher_bytes)
# plain_hex = plain_bytes.hex()

# print('decrypted:', plain_hex)
# print('match ref:', plain_hex == hex(plaintext_ref)[2:].zfill(32))

# Hkdf(input_key_material=sbitvec.from_hex(hex(ck)[2:].zfill(64))).expand()


if __name__ == '__main__':
    party = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    test_asym(party)