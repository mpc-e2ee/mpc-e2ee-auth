def reverse_bits_in_nibble(hex_char: str) -> str:
    """
    把一个十六进制字符对应的4个bit倒序
    例如:
    1 -> 0001 -> 1000 -> 8
    a -> 1010 -> 0101 -> 5
    """
    v = int(hex_char, 16)
    b = f"{v:04b}"[::-1]
    return f"{int(b, 2):x}"


def process_hex(hex_str: str):
    """
    对十六进制字符串做4种打印：
    1. 原封不动
    2. 总体倒序
    3. 总体正序，每个4bit单位内倒序
    4. 总体倒序，每个4bit单位内正序
    """
    hex_str = hex_str.strip().lower()

    if not hex_str:
        raise ValueError("输入不能为空")

    if any(c not in "0123456789abcdef" for c in hex_str):
        raise ValueError(f"含有非法字符: {hex_str}")

    units = list(hex_str)  # 每4bit一个单位，即1个hex字符

    case1 = "".join(units)
    case2 = "".join(units[::-1])
    case3 = "".join(reverse_bits_in_nibble(ch) for ch in units)
    case4 = "".join(units[::-1])

    return case1, case2, case3, case4


def decimal_to_hex(decimal_str: str, pad_to_bits: int = None) -> str:
    """
    十进制字符串 -> 十六进制字符串
    pad_to_bits:
        - None: 不补零
        - 64 / 128 / 256 ... : 补到对应位宽
    """
    decimal_str = decimal_str.strip()

    if not decimal_str:
        raise ValueError("十进制输入不能为空")

    if not decimal_str.isdigit():
        raise ValueError(f"不是合法的非负十进制整数: {decimal_str}")

    value = int(decimal_str)
    hex_str = format(value, "x")  # 不带0x

    if pad_to_bits is not None:
        if pad_to_bits % 4 != 0:
            raise ValueError("pad_to_bits 必须是 4 的倍数")
        hex_len = pad_to_bits // 4
        hex_str = hex_str.zfill(hex_len)

    return hex_str


def process_decimal(decimal_str: str, pad_to_bits: int = None):
    """
    十进制 -> 十六进制 -> 调用打印函数
    """
    hex_str = decimal_to_hex(decimal_str, pad_to_bits=pad_to_bits)
    case1, case2, case3, case4 = process_hex(hex_str)

    print("十进制输入               :", decimal_str)
    print("转成十六进制             :", hex_str)
    print(f"十六进制长度             : {len(hex_str)} 个字符 ({len(hex_str) * 4} bit)")
    print("1. 原封不动              :", case1)
    print("2. 总体倒序              :", case2)
    print("3. 总体正序每单位内倒序  :", case3)
    print("4. 总体倒序每单位内正序  :", case4)
    print()


# 你的示例十进制
decimal_list = [
    "35374687181490208823847828310011089173711360064403872988450228438359008171341",
]

for d in decimal_list:
    # 不补零，按实际长度输出
    process_decimal(d)

    # 如果你想固定成256位再输出，就用这个：
    # process_decimal(d, pad_to_bits=256)