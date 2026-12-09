#!/usr/bin/python3
import sys, random
from Crypto.Cipher import AES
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

    def hkdf_r(self, rk_i, dh):
        if len(rk_i) != 32:
            raise ValueError("rk_i must be 32 bytes")
        if len(dh) != 32:
            raise ValueError("dh must be 32 bytes")

        derived = Hkdf(input_key_material=dh, salt=rk_i).expand(length=64)
        rk_next = derived[:32]
        ck_0 = derived[32:]
        return rk_next, ck_0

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

# ck = 0x29fffab8c79bcb794a4453e3bb27f06b46d7dc4bbb39bcde52b385398fb0a29e
# ck = ChainKey(ck.to_bytes(32, byteorder='big'))
# client = Client(['localhost'] * 3, 15000, 0)

# mstate = MessageState(ck, client)
# test(mstate.rec_message(), bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"))
# test(mstate.rec_message(), bytes.fromhex("ae2d8a571e03ac9c9eb76fac45af8e51"))
# test(mstate.rec_message(), bytes.fromhex("30c81c46a35cebdbbdceea413e853de7"))

message_hash = bytes.fromhex("250B80700989918B8E3086DD823F8CBBBDE65846DD1ADA30F13D72A4B7B272DC")
salt = bytes.fromhex("C5F1AB6DD5B8EEADA7CBD652A8C9205F22503FB159B25B42D7F12EB203226337")
hkdf = Hkdf(input_key_material=message_hash, salt=salt)
prf = hkdf._prk
print("PRK:", prf.hex())
key = hkdf.expand(length=64)
print("Expanded key:", key.hex())