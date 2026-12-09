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

    inner_hash = sha256(sbitvec.from_vec(reversed(sbitvec.from_vec(ipad.v + message.v).reverse_bytes().v)))
    inner_hash = sbitvec.from_vec(reversed(inner_hash.v))
    opad_hash = sha256(sbitvec.from_vec(sbitvec.from_vec(reversed(opad.reverse_bytes().v)).v + inner_hash.v))
    return opad_hash


# key: 32 bytes
def test_hmac_sha256(key, message):
    block_size = 64  # SHA-256分组长度
    block_size_bits = block_size * 8

    # 密钥预处理
    if len(key.v) > block_size_bits:
        key_hash_input = sbitvec.from_vec(reversed(key.reverse_bytes().v))
        key = sha256(key_hash_input)
        key = sbitvec.from_vec(key.reverse_bytes().v)
    if len(key.v) < block_size_bits:
        sbn = sbits.get_type(1)
        padding = [sbn(0)] * (block_size_bits - len(key.v))
        key = sbitvec.from_vec(key.v + padding)

    # print("len(key):", len(key.v))  # 512bit_xor

    # key.reveal_print_hex()

    ipad = sbitvec.from_hex("36" * 64)

    # print_ln("len(key): %s", len(key.v))
    # key.reveal_print_hex()

    # print_ln("len(ipad): %s", len(ipad.v))
    # ipad.reveal_print_hex()
    # for i in range(16):
    #     print_ln('Bit %s: %s', i, key.v[i].reveal())


    ipad = key.bit_xor(ipad)

    # print_ln("len(new ipad): %s", len(ipad.v))
    # ipad.reveal_print_hex()

    opad = key.bit_xor(sbitvec.from_hex("5C" * 64))

    # ipad.reveal_print_hex()
    # opad.reveal_print_hex()
    
    # # 计算内层哈希

    # print("# print without reverse")
    # key.reveal_print_hex()
    # ipad.reveal_print_hex()
    # for x in key.elements():
    #     x.reveal().print_reg()
    # print("# end")

    inner_input = sbitvec.from_vec(ipad.v + message.v)

    # print_ln("len(inner_input): %s", len(inner_input.v))
    # inner_input.reveal_print_hex()

    # print("len(key):", len(inner_input.v))  

    # inner_input = sbitvec.from_hex("a1", reverse=False)
    # inner_input = sbitvec.from_hex("a11111111111111111a11111111111111111a11111111111111111a11111111111111111a11111111111111111", reverse=False)
    # print('%s', inner_input.v)
    # print_ln('len = %s', len(inner_input.v))
    # inner_input.reveal_print_hex()

    # inner_input.reveal_print_hex()

    # vec inputs hash function is little endian
    # print("input", inner_input.v)

    # print_ln("input for inner hash:")
    # for x in inner_input.reverse_bytes().v:
    #     x.reveal().print_reg()

    inner_input = sbitvec.from_vec(reversed(inner_input.reverse_bytes().v))
    # inner_input.reveal_print_hex()

    # print_ln("input for inner hash:")
    # for x in inner_input.reverse_bytes().v:
    #     x.reveal().print_reg()

    inner_hash = sha256(inner_input)

    # res_bits = sbitvec(res, 32, 32)

    # h = sha256(res_bits)
    # h.reveal().print_reg()
    # inner_hash = sha256(ipad + message)
    # inner_hash = sha256(sbitvec.from_vec(ipad.v + msg))

    
    # inner_hash.reveal().print_reg()

    # print_ln("len(inner_hash): %s", len(inner_hash.v))
    # inner_hash.reveal_print_hex()
    # inner_hash.reveal().print_reg()
    # for x in inner_hash.v:
    #     x.reveal().print_reg()
    inner_hash = sbitvec.from_vec(reversed(inner_hash.v))
    # for x in inner_hash.v:
    #     x.reveal().print_reg()
    # print_ln("len(opad): %s", len(opad.v))
    # opad.reveal_print_hex()

    
    opad = sbitvec.from_vec(reversed(opad.reverse_bytes().v))
    # for x in opad.v:
    #     x.reveal().print_reg()
    opad_input = sbitvec.from_vec(opad.v + inner_hash.v)

    # for x in opad_input.v:
    #     x.reveal().print_reg()
    # print_ln("len(opad_input): %s", len(opad_input.v))
    # opad_input.reveal_print_hex()
    opad_hash = sha256(opad_input)

    opad_hash.reveal().print_reg()
    return opad_hash
    
    # # 计算外层哈希
    # return hashlib.sha256(opad + inner_hash).hexdigest()

# 测试
# key = sbitvec.from_hex("9f3c2a7b8e4d1c6a5b0f99887766554433221100ffeeddccbbaa998877665544", reverse=False)
# msg = sbitvec.from_hex("9f3c2a7b8e4d1c6a5b0f99887766554433221100ffeeddccbbaa998877665544", reverse=False)
key = sbitvec.from_hex("29fffab8c79bcb794a4453e3bb27f06b46d7dc4bbb39bcde52b385398fb0a29e")
msg = sbitvec.from_hex("01")
# test_hmac_sha256(key, msg)
# print(hmac_sha256(key, msg))  

# for x in msg.v:
#     x.reveal().print_reg()
# for x in pseudo_random_key.v:
#     x.reveal().print_reg()
for x in key.v:
    x.reveal().print_reg()
# for x in msg.v:
#     x.reveal().print_reg()

a = hmac_sha256(key, msg)
a.reveal().print_reg()

# import hmac
# digest = hmac.new(key, msg, hashlib.sha256).hexdigest()
# print(digest)  

#9 4 f
#9 2 f

# 2 9 f 

# - - - 1 0 0 1 0 1 0 0

# - - - 0 0 1 0 1 0 0 1

# 1 0 0 1 0 1 0 0 - - -

# 1 0 0 1 0 1 0 0 - - -