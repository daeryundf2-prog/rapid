"""Block encodings ([MS-PST] 5.1, 5.2), CRC (5.3) and signature (5.5) of PST/OST files."""

from __future__ import annotations

import zlib

CRYPT_NONE = 0
CRYPT_PERMUTE = 1
CRYPT_CYCLIC = 2
CRYPT_NAMES = {CRYPT_NONE: "none", CRYPT_PERMUTE: "permute", CRYPT_CYCLIC: "cyclic"}

_ENCODE = bytes.fromhex(
    "41361362a8216ebbf416cc047f64e85d1ef2cb2a74c55e35d295479e962d9a884c7d843fdbac31b6485ff6c4d8398be7"
    "233b388ec8c1df25b120a546604e9cfbaad35651457c550007c92b9d859b09a08fadb30f63ab894bd7a7155a716642bf"
    "264a6b98faea7753b270052cfd593a867ece06eb827857c78d43afb41cd45bcde2e9274fc3087280cfb0eff5286dbe30"
    "4d3492d50e3c2232e5e4f99fc2d10a8112e1ee918376e397e6618a1779a4b7dc907a5c8c02a6ca69de501a1193b95287"
    "58fced1d37491b6ae0293399bd6cd994f340546ff0c673b8d63e6518441fdd6710f10c19ecae03a1147ba90bfff8a3c0"
    "a201f72ebc2468750dfeba2fb5d0da3d"
)
_MIDDLE = bytes.fromhex(
    "14530f56b3c87a9ceb65481716159f02cc547c83000d0c0ba262a876dbd9edc7c5a4dcac8574d6d0a79bae9a967166c3"
    "6399b8dd73928e847da55ed15d93b1575150808952944f4e0a6bbc8d7f6e47464140440111cb033ff7f4e1a98f3c3af9"
    "fbf0193082092ec99da08649ee6f4d6dc42d813425871b88aafc06a11238fd4c4272641337246a757743ffe6b44b365c"
    "e4d8353d45b92cecb7312b290768a30e697b189e2139be281a5b78f523ca2ab0af3efe048ce7e5983295d3f64ae8a6ea"
    "e9f3d52f7020f21f0567ad5510cecde3273bdabad7c226d4911dd21c2233f8faf15aefcf90b68bb5bdc0bf08971e6ce2"
    "61e0c6c159abbb58de5fdf60797eb28a"
)


def _inverse(table: bytes) -> bytes:
    result = bytearray(256)
    for index, value in enumerate(table):
        result[value] = index
    return bytes(result)


_DECODE = _inverse(_ENCODE)


def _cyclic_tables() -> list[bytes]:
    tables = []
    for high in range(256):
        shift_up = bytes((value + high) & 0xFF for value in range(256))
        shift_down = bytes((value - high) & 0xFF for value in range(256))
        tables.append(_ENCODE.translate(shift_up).translate(_MIDDLE).translate(shift_down).translate(_DECODE))
    return tables


_CYCLIC: list[bytes] = []


def _add_bytes(data: bytes, ramp: bytes) -> bytes:
    """Byte-wise ``(data + ramp) % 256`` on two big integers, even and odd bytes apart so no carry crosses a byte."""
    size = len(data)
    mask = int.from_bytes((b"\xff\x00" * (size // 2 + 1))[:size], "little")
    left, right = int.from_bytes(data, "little"), int.from_bytes(ramp, "little")
    even = ((left & mask) + (right & mask)) & mask
    odd = (((left >> 8) & mask) + ((right >> 8) & mask)) & mask
    return (even | odd << 8).to_bytes(size + 2, "little")[:size]


_RAMP = bytes(range(256))
_RAMP_DOWN = bytes(-value & 0xFF for value in range(256))


def cyclic(data: bytes, key: int) -> bytes:
    """[MS-PST] 5.2: encoding and decoding are the same operation; ``key`` is the low half of the block id."""
    if not _CYCLIC:
        _CYCLIC.extend(_cyclic_tables())
    word = (key ^ key >> 16) & 0xFFFF
    size, low = len(data), word & 0xFF
    repeats = size // 256 + 2
    shifted = _add_bytes(data, (_RAMP * repeats)[low : low + size])
    out = bytearray()
    position, high = 0, word >> 8
    while position < size:
        end = min(size, position + 256 - ((low + position) & 0xFF))
        out += shifted[position:end].translate(_CYCLIC[high])
        position, high = end, (high + 1) & 0xFF
    return _add_bytes(bytes(out), (_RAMP_DOWN * repeats)[low : low + size])


def decode(data: bytes, method: int, bid: int) -> bytes:
    if method == CRYPT_PERMUTE:
        return data.translate(_DECODE)
    if method == CRYPT_CYCLIC:
        return cyclic(data, bid & 0xFFFFFFFF)
    return data


def encode(data: bytes, method: int, bid: int) -> bytes:
    if method == CRYPT_PERMUTE:
        return data.translate(_ENCODE)
    return decode(data, method, bid)


def crc32(data: bytes) -> int:
    """The CRC of [MS-PST] 5.3: the ZIP polynomial without the initial and the final inversion."""
    return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF


def signature(offset: int, bid: int) -> int:
    value = (offset ^ bid) & 0xFFFFFFFF
    return (value >> 16 ^ value) & 0xFFFF
