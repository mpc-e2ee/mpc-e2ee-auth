#!/usr/bin/env python3
"""Generate AES-256 decryption circuits in Bristol Fashion format.

The core circuit has the same bit ordering as EMP's aes_256.txt:
    input  = key[256] || ciphertext[128]
    output = plaintext[128]

With --cbc, the second input group is previous_block_or_iv[128] ||
ciphertext[128], and the circuit additionally performs the CBC XOR.
"""

from __future__ import annotations

import argparse
from pathlib import Path


SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
    0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0,
    0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC,
    0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A,
    0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0,
    0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B,
    0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85,
    0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5,
    0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17,
    0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88,
    0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C,
    0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9,
    0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6,
    0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E,
    0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94,
    0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68,
    0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

INV_SBOX = tuple(SBOX.index(i) for i in range(256))
RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def anf_coefficients(table: tuple[int, ...], output_bit: int) -> list[int]:
    coeff = [(table[x] >> output_bit) & 1 for x in range(256)]
    for bit in range(8):
        for mask in range(256):
            if mask & (1 << bit):
                coeff[mask] ^= coeff[mask ^ (1 << bit)]
    return coeff


SBOX_ANF = tuple(anf_coefficients(SBOX, bit) for bit in range(8))
INV_SBOX_ANF = tuple(anf_coefficients(INV_SBOX, bit) for bit in range(8))


class Circuit:
    def __init__(self, input_count: int):
        self.input_count = input_count
        self.next_wire = input_count
        self.gates: list[tuple[int, ...] | tuple[int, int, int, str]] = []
        self.zero = self.xor(0, 0)
        self.one = self.inv(self.zero)

    def binary(self, a: int, b: int, kind: str) -> int:
        out = self.next_wire
        self.next_wire += 1
        self.gates.append((a, b, out, kind))
        return out

    def xor(self, a: int, b: int) -> int:
        return self.binary(a, b, "XOR")

    def and_(self, a: int, b: int) -> int:
        return self.binary(a, b, "AND")

    def inv(self, a: int) -> int:
        out = self.next_wire
        self.next_wire += 1
        self.gates.append((a, out))
        return out

    def xor_many(self, wires: list[int]) -> int:
        if not wires:
            return self.zero
        result = wires[0]
        for wire in wires[1:]:
            result = self.xor(result, wire)
        return result

    def xor_bytes(self, a: list[int], b: list[int]) -> list[int]:
        return [self.xor(x, y) for x, y in zip(a, b)]

    def sbox(self, byte: list[int], inverse: bool = False) -> list[int]:
        # All non-empty monomials of the eight input bits are shared by the
        # eight output ANFs. This avoids synthesizer/toolchain dependencies.
        monomial: list[int | None] = [None] * 256
        monomial[0] = self.one
        for mask in range(1, 256):
            low_bit = mask & -mask
            bit_index = low_bit.bit_length() - 1
            rest = mask ^ low_bit
            monomial[mask] = (
                byte[bit_index]
                if rest == 0
                else self.and_(monomial[rest], byte[bit_index])  # type: ignore[arg-type]
            )

        coefficients = INV_SBOX_ANF if inverse else SBOX_ANF
        return [
            self.xor_many(
                [monomial[mask] for mask in range(256) if coefficients[bit][mask]]  # type: ignore[list-item]
            )
            for bit in range(8)
        ]

    def mul_x(self, byte: list[int]) -> list[int]:
        high = byte[7]
        # Little-endian bit order, modulus x^8 + x^4 + x^3 + x + 1.
        return [
            high,
            self.xor(byte[0], high),
            byte[1],
            self.xor(byte[2], high),
            self.xor(byte[3], high),
            byte[4],
            byte[5],
            byte[6],
        ]

    def gf_mul_const(self, byte: list[int], constant: int) -> list[int]:
        result = [self.zero] * 8
        term = byte
        for bit in range(8):
            if constant & (1 << bit):
                result = self.xor_bytes(result, term)
            term = self.mul_x(term)
        return result

    def mix_columns_inverse(self, state: list[list[int]]) -> list[list[int]]:
        out: list[list[int]] = []
        for column in range(4):
            a = state[column * 4:column * 4 + 4]
            out.extend(
                [
                    self.xor_many_bytes((self.gf_mul_const(a[0], 14),
                                         self.gf_mul_const(a[1], 11),
                                         self.gf_mul_const(a[2], 13),
                                         self.gf_mul_const(a[3], 9))),
                    self.xor_many_bytes((self.gf_mul_const(a[0], 9),
                                         self.gf_mul_const(a[1], 14),
                                         self.gf_mul_const(a[2], 11),
                                         self.gf_mul_const(a[3], 13))),
                    self.xor_many_bytes((self.gf_mul_const(a[0], 13),
                                         self.gf_mul_const(a[1], 9),
                                         self.gf_mul_const(a[2], 14),
                                         self.gf_mul_const(a[3], 11))),
                    self.xor_many_bytes((self.gf_mul_const(a[0], 11),
                                         self.gf_mul_const(a[1], 13),
                                         self.gf_mul_const(a[2], 9),
                                         self.gf_mul_const(a[3], 14))),
                ]
            )
        return out

    def xor_many_bytes(self, values: tuple[list[int], ...]) -> list[int]:
        return [self.xor_many([value[bit] for value in values]) for bit in range(8)]

    @staticmethod
    def shift_rows_inverse(state: list[list[int]]) -> list[list[int]]:
        out = list(state)
        for row in range(4):
            values = state[row::4]
            values = values[-row:] + values[:-row] if row else values
            out[row::4] = values
        return out

    def key_expansion_256(self, key: list[list[int]]) -> list[list[list[int]]]:
        words = [key[i:i + 4] for i in range(0, 32, 4)]
        for i in range(8, 60):
            temp = list(words[i - 1])
            if i % 8 == 0:
                temp = temp[1:] + temp[:1]
                temp = [self.sbox(byte) for byte in temp]
                temp[0] = self.xor_bytes(temp[0], self.constant_byte(RCON[i // 8]))
            elif i % 8 == 4:
                temp = [self.sbox(byte) for byte in temp]
            words.append([self.xor_bytes(words[i - 8][j], temp[j]) for j in range(4)])
        return [sum(words[round_index * 4:round_index * 4 + 4], [])
                for round_index in range(15)]

    def constant_byte(self, value: int) -> list[int]:
        return [self.one if value & (1 << bit) else self.zero for bit in range(8)]

    def aes256_decrypt(self, key: list[list[int]], ciphertext: list[list[int]]) -> list[list[int]]:
        round_keys = self.key_expansion_256(key)
        state = [self.xor_bytes(a, b) for a, b in zip(ciphertext, round_keys[14])]
        for round_index in range(13, 0, -1):
            state = self.shift_rows_inverse(state)
            state = [self.sbox(byte, inverse=True) for byte in state]
            state = [self.xor_bytes(a, b) for a, b in zip(state, round_keys[round_index])]
            state = self.mix_columns_inverse(state)
        state = self.shift_rows_inverse(state)
        state = [self.sbox(byte, inverse=True) for byte in state]
        return [self.xor_bytes(a, b) for a, b in zip(state, round_keys[0])]

    def copy_outputs_last(self, output_bits: list[int]) -> list[int]:
        # Bristol outputs are the final output_count wires.
        return [self.xor(wire, self.zero) for wire in output_bits]

    def write(self, path: Path, input_groups: tuple[int, int], output_bits: list[int]) -> None:
        self.copy_outputs_last(output_bits)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="ascii") as output:
            output.write(f"{len(self.gates)} {self.next_wire}\n")
            output.write(f"2 {input_groups[0]} {input_groups[1]}\n")
            output.write("1 128\n\n")
            for gate in self.gates:
                if len(gate) == 2:
                    source, destination = gate
                    output.write(f"1 1 {source} {destination} INV\n")
                else:
                    left, right, destination, kind = gate
                    output.write(f"2 1 {left} {right} {destination} {kind}\n")


def bytes_from_integer_input(start: int, byte_count: int) -> list[list[int]]:
    # EMP Integer bits are little-endian across the complete integer. Convert
    # to AES's standard, most-significant-byte-first byte sequence.
    return [
        [start + (byte_count - 1 - byte_index) * 8 + bit for bit in range(8)]
        for byte_index in range(byte_count)
    ]


def bytes_to_integer_output(bytes_msb_first: list[list[int]]) -> list[int]:
    return [
        wire
        for byte in reversed(bytes_msb_first)
        for wire in byte
    ]


def generate(path: Path, cbc: bool) -> Circuit:
    second_input_size = 256 if cbc else 128
    circuit = Circuit(256 + second_input_size)
    key = bytes_from_integer_input(0, 32)
    if cbc:
        previous = bytes_from_integer_input(256, 16)
        ciphertext = bytes_from_integer_input(384, 16)
    else:
        previous = None
        ciphertext = bytes_from_integer_input(256, 16)

    plaintext = circuit.aes256_decrypt(key, ciphertext)
    if previous is not None:
        plaintext = [
            circuit.xor_bytes(plain_byte, previous_byte)
            for plain_byte, previous_byte in zip(plaintext, previous)
        ]
    circuit.write(path, (256, second_input_size), bytes_to_integer_output(plaintext))
    print(f"wrote {path}: {len(circuit.gates)} gates, {circuit.next_wire} wires")
    return circuit


def integer_bits(hex_value: str, bit_count: int) -> list[bool]:
    value = int(hex_value, 16)
    return [bool((value >> bit) & 1) for bit in range(bit_count)]


def evaluate(circuit: Circuit, inputs: list[bool]) -> int:
    wires = inputs + [False] * (circuit.next_wire - len(inputs))
    next_wire = circuit.input_count
    for gate in circuit.gates:
        if len(gate) == 2:
            source, destination = gate
            assert destination == next_wire
            wires[destination] = not wires[source]
        else:
            left, right, destination, kind = gate
            assert destination == next_wire
            wires[destination] = (
                wires[left] ^ wires[right]
                if kind == "XOR"
                else wires[left] and wires[right]
            )
        next_wire += 1
    output_start = circuit.next_wire - 128
    return sum(int(wires[output_start + bit]) << bit for bit in range(128))


def self_test(circuit: Circuit, cbc: bool) -> None:
    # NIST FIPS-197 AES-256 known-answer vector.
    key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    ciphertext = "8ea2b7ca516745bfeafc49904b496089"
    plaintext = int("00112233445566778899aabbccddeeff", 16)
    inputs = integer_bits(key, 256)
    if cbc:
        previous = "0f0e0d0c0b0a09080706050403020100"
        inputs += integer_bits(previous, 128)
        inputs += integer_bits(ciphertext, 128)
        expected = plaintext ^ int(previous, 16)
    else:
        inputs += integer_bits(ciphertext, 128)
        expected = plaintext
    actual = evaluate(circuit, inputs)
    if actual != expected:
        raise SystemExit(f"self-test failed: got {actual:032x}, expected {expected:032x}")
    print(f"self-test passed: {actual:032x}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        default=Path("Programs/Circuits/aes_256_decrypt.txt"),
    )
    parser.add_argument(
        "--cbc",
        action="store_true",
        help="generate key || previous-block/IV || ciphertext -> plaintext",
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    circuit = generate(args.output, args.cbc)
    if args.self_test:
        self_test(circuit, args.cbc)


if __name__ == "__main__":
    main()
