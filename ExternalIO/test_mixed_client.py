#!/usr/bin/python3

import sys, random

sys.path.insert(0, 'ExternalIO')

from client import *

party = int(sys.argv[1])

client = Client(['localhost'], 15000 + party, 0)

if party < 3:
    client.send_public_inputs([1])

x = [client.receive_plain_values() for i in range(3)]
# print("client received: %s", x)
client.send_public_inputs(a + b + c for a, b, c in zip(*x))
# print("client sent: %s", [a + b + c for a, b, c in zip(*x)])

# print("client received [0]: %s", x[0])
# print("client received [1]: %s", x[1])


