from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from hkdf import Hkdf
import hmac, hashlib

class KeyStore():
    def __init__(self):
        self.id_private_keys = X25519PrivateKey.generate()
        self.id_public_keys = self.id_private_keys.public_key()
        self.pre_private_keys = X25519PrivateKey.generate()
        self.pre_public_keys = self.pre_private_keys.public_key()
        self.ephemeral_pre_private_key_bundle = [X25519PrivateKey.generate() for _ in range(10)]
        self.ephemeral_pre_public_key_bundle = [key.public_key() for key in self.ephemeral_pre_private_key_bundle]
        self.ephemeral_pre_public_key_bundle_idx = 0
    
    def send_to_server(self):
        pass

class PartnerKeyStore():
    def __init__(self, id_public_key, pre_public_key, ephemeral_pre_public_key, ephemeral_pre_public_key_idx):
        self.id_public_keys = id_public_key
        self.pre_public_keys = pre_public_key
        self.ephemeral_pre_public_key_bundle = ephemeral_pre_public_key
        self.ephemeral_pre_public_key_bundle_idx = ephemeral_pre_public_key_idx

class SimulateServerFunction():
    def __init__(self):
        self.id_private_keys = X25519PrivateKey.generate()
        self.id_public_keys = self.id_private_keys.public_key()
        self.pre_private_keys = X25519PrivateKey.generate()
        self.pre_public_keys = self.pre_private_keys.public_key()
        self.ephemeral_pre_private_key_bundle = [X25519PrivateKey.generate() for _ in range(10)]
        self.ephemeral_pre_public_key_bundle = [key.public_key() for key in self.ephemeral_pre_private_key_bundle]
        self.ephemeral_pre_public_key_bundle_idx = 0
    
    def get_partner_material(self):
        return PartnerKeyStore(
            self.id_public_keys,
            self.pre_public_keys,
            self.ephemeral_pre_public_key_bundle[self.ephemeral_pre_public_key_bundle_idx], 
            self.ephemeral_pre_public_key_bundle_idx
        )

def hkdf_r(input_material):
   hkdf = Hkdf(input_key_material=input_material, salt=b'\x00' * 32).expand(length=64)
   rk = hkdf[:32]
   ck = hkdf[32:]
   return rk, ck

def hkdf_m(ck):
    ck_next = hmac.new(ck, msg=b'\x00', digestmod=hashlib.sha256).digest()
    mk_hmac = hmac.new(ck, msg=b'\x01', digestmod=hashlib.sha256).digest()
    expanded = Hkdf(input_key_material=mk_hmac, salt=b'\x00' * 32).expand(length=64)
    mk = expanded[:32]
    mac_key = expanded[32:]
    return ck_next, mk, mac_key

def main():
    key_store = KeyStore()
    partner_key_store = SimulateServerFunction().get_partner_material()

    ek = X25519PrivateKey.generate()
    epk = ek.public_key()
    rchk = X25519PrivateKey.generate()
    rchpk = rchk.public_key()

    ms = key_store.id_private_keys.exchange(partner_key_store.pre_public_keys) \
        + ek.exchange(partner_key_store.id_public_keys) \
        + ek.exchange(partner_key_store.pre_public_keys) \
        + ek.exchange(partner_key_store.ephemeral_pre_public_key_bundle)
    
    print("master secret:", ms.hex())

    rk, _ = hkdf_r(ms)

    print('root key 0:', rk.hex())

    rk, ck = hkdf_r(rchk.exchange(partner_key_store.pre_public_keys) + rk)

    print('root key 1:', rk.hex())
    print('chain key 0:', ck.hex())

    ck, mk, mac_key = hkdf_m(ck)

    print('chain key 1:', ck.hex())
    print('message key 0:', mk.hex())
    print('mac key 0:', mac_key.hex())


main()