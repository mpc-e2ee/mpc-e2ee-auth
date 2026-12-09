from circuit import sha256

listen_for_clients(15000)
socket = accept_client_connection(15000)

for i in range(3):
    x = personal.read_int_from_socket(i, socket, 1)
    sint(x).write_fully_to_socket(socket)

# res = sum(sfix.read_from_socket(socket, 1))
res = sum(sint.read_from_socket(socket, 1))
# print_ln('result: %s', res.reveal())

print_ln('result 1: %s', res.reveal())

# sbitvecint(x, n, m)
# reverse=True
res_bits = sbitvec(res, 32, 32)

h = sha256(res_bits)
h.reveal().print_reg()

print_ln('result 2')
res_final = sint(res_bits)

print_ln('result 3')
# res_final.reveal().print_reg()

print_ln('result: %s', res_final.reveal())


'''
    # verify hash of 3
    import hashlib

    def reverse_bits_in_byte(b):
        return int('{:08b}'.format(b)[::-1], 2)

    # 3 → 4字节 little-endian
    x = (3).to_bytes(4, byteorder='little')

    # 每个 byte 内部再反转 bit
    x = bytes(reverse_bits_in_byte(b) for b in x)

    print(hashlib.sha256(x).hexdigest())
'''