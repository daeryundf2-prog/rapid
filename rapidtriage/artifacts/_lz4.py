"""Bounded decoder for one LZ4 block (lz4_Block_format.md of the LZ4 project)."""

from __future__ import annotations

WINDOW_BYTES = 65535


class Lz4Error(ValueError):
    """The block breaks the format or does not hold exactly the stated number of bytes."""


def decode_lz4_block(data: bytes | memoryview, size: int, window: bytes = b"") -> bytes:
    """The ``size`` bytes of a block; ``window`` is the output before it that its matches may reach back to.

    ``size`` comes from the enclosing format; the output never grows beyond it, and the caller bounds it."""
    data = bytes(data)
    output = bytearray(window[-WINDOW_BYTES:])
    start = len(output)
    limit = start + size
    position, end = 0, len(data)
    try:
        while True:
            token = data[position]
            position += 1
            length = token >> 4
            if length == 15:
                while (extra := data[position]) == 255:
                    length += 255
                    position += 1
                length += extra
                position += 1
            if position + length > end or len(output) + length > limit:
                raise Lz4Error("literal-length")
            output += data[position : position + length]
            position += length
            if position == end:
                break
            offset = data[position] | data[position + 1] << 8
            position += 2
            if not 0 < offset <= len(output):
                raise Lz4Error("match-offset")
            length = token & 15
            if length == 15:
                while (extra := data[position]) == 255:
                    length += 255
                    position += 1
                length += extra
                position += 1
            length += 4
            if len(output) + length > limit:
                raise Lz4Error("match-length")
            source = len(output) - offset
            if length <= offset:
                output += output[source : source + length]
            else:
                # WHY: format rule: a match may be longer than its offset and then repeats the bytes just written.
                output += (output[source:] * (length // offset + 1))[:length]
    except IndexError:
        raise Lz4Error("truncated-block") from None
    if len(output) != limit:
        raise Lz4Error("decoded-size")
    return bytes(memoryview(output)[start:])
