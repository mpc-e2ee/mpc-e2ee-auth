def reverse_bits_in_nibble(hex_char: str) -> str:
    v = int(hex_char, 16)
    b = f"{v:04b}"[::-1]
    return f"{int(b, 2):x}"


def process(hex_str: str):
    hex_str = hex_str.strip().lower()

    if not hex_str:
        raise ValueError("输入不能为空")

    if any(c not in "0123456789abcdef" for c in hex_str):
        raise ValueError(f"含有非法字符: {hex_str}")

    # 每个 hex 字符是 4 bit，所以只要是整数个 hex 字符就行
    bit_len = len(hex_str) * 4

    # 这里按你的需求，限制常见的 64/128/256 位
    if bit_len not in (64, 128, 256):
        raise ValueError(f"当前只支持 64/128/256 位，当前是 {bit_len} 位")

    units = list(hex_str)  # 每4bit一个单位

    case1 = "".join(units)                                  # 原封不动
    case2 = "".join(units[::-1])                            # 总体倒序
    case3 = "".join(reverse_bits_in_nibble(ch) for ch in units)  # 总体正序，每单位内倒序
    case4 = "".join(units[::-1])                            # 总体倒序，每单位内正序

    return case1, case2, case3, case4


hex_list = [
    "3329b8383eb39ca3822cf1464f35e1b97f2b9b19ee5def8bcf69ecc0d8d2c3d6",                  # 256位
]

for i, h in enumerate(hex_list, 1):
    case1, case2, case3, case4 = process(h)

    print(f"=== 第 {i:02d} 组 ===")
    print(f"位宽                    : {len(h) * 4} bit")
    print(f"输入                    : {h}")
    print(f"1. 原封不动             : {case1}")
    print(f"2. 总体倒序             : {case2}")
    print(f"3. 总体正序每单位内倒序 : {case3}")
    print(f"4. 总体倒序每单位内正序 : {case4}")
    print()