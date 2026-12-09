import hashlib

def hmac_sha256(key, message):
    block_size = 64  # SHA-256分组长度
    # 密钥预处理
    if len(key) > block_size:
        key = hashlib.sha256(key).digest()
    key = key.ljust(block_size, b'\x00')

    # print("len(key):", len(key))  # 512bit_xor
    # print("key:", key.hex())
    
    # 生成填充值
    ipad = bytes([x ^ 0x36 for x in key])
    opad = bytes([x ^ 0x5C for x in key])

    # print("key:", key.hex())
    # print("ipad:", ipad.hex())
    # print("opad:", opad.hex())
    
    # 计算内层哈希
    inner_input = ipad + message

    # print("input for inner hash:", inner_input.hex())

    # print("input for inner hash:", inner_input.hex())
    inner_hash = hashlib.sha256(inner_input).digest()

    print("inner_hash:", inner_hash.hex())
    
    # 计算外层哈希
    opad_input = opad + inner_hash
    print("input for outer hash:", opad_input.hex())

    return hashlib.sha256(opad + inner_hash).hexdigest()

# 测试
key = bytes.fromhex('f5e4c17ec7e224a19614b6fd7ca145624ab0d460b5725a6cae91b440663f0938')
msg = bytes.fromhex('7e3e0d4a7b41e46a6cbd2bdf1c6ea33e')
print("result: ", hmac_sha256(key, msg)) 