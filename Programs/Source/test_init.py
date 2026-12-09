import secrets

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

partner_private_key = Ed25519PrivateKey.generate()
partner_public_key = other_private_key.public_key()

class KeyStore():
    def __init__(self):
        self.id_private_keys = Ed25519PrivateKey.generate()
        self.id_public_keys = self.private_keys.public_key()
        self.pre_private_keys = Ed25519PrivateKey.generate()
        self.pre_public_keys = self.pre_private_keys.public_key()
        self.signature_pre_public_keys = self.id_private_keys.sign(self.pre_public_keys.public_bytes())
        self.ephemeral_pre_private_key_bundle = [Ed25519PrivateKey.generate() for _ in range(10)]
        self.ephemeral_pre_public_key_bundle = [key.public_key() for key in self.ephemeral_pre_private_key_bundle]
    
    def send_to_server(self):
        pass

class PartnerKeyStore():
    def __init__(self, id_public_key, pre_public_key, signature_pre_public_key, ephemeral_pre_public_key):
        self.id_public_keys = id_public_key
        self.pre_public_keys = pre_public_key
        self.signature_pre_public_keys = signature_pre_public_key
        self.ephemeral_pre_public_key_bundle = ephemeral_pre_public_key
        self.ephemeral_pre_public_key_bundle_idx = 0

    
class SimulateServerFunction():
    def __init__(self):
        self.id_private_keys = Ed25519PrivateKey.generate()
        self.id_public_keys = self.private_keys.public_key()
        self.pre_private_keys = Ed25519PrivateKey.generate()
        self.pre_public_keys = self.pre_private_keys.public_key()
        self.signature_pre_public_keys = self.id_private_keys.sign(self.pre_public_keys.public_bytes())
        self.ephemeral_pre_private_key_bundle = [Ed25519PrivateKey.generate() for _ in range(10)]
        self.ephemeral_pre_public_key_bundle = [key.public_key() for key in self.ephemeral_pre_private_key_bundle]
        self.ephemeral_pre_public_key_bundle_idx = 0
    
    def get_partner_material(self):
        return PartnerKeyStore(
            self.id_public_keys,
            self.pre_public_keys,
            self.signature_pre_public_keys,
            self.ephemeral_pre_public_key_bundle[self.ephemeral_pre_public_key_bundle_idx], 
            self.ephemeral_pre_public_key_bundle_idx
        )

def main():
    key_store = KeyStore()
    partner_key_store = SimulateServerFunction().get_partner_material()
