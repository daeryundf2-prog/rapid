"""Build a deterministic tracev3 stream from little-endian wire fields."""

from struct import pack

BOOT = '11' * 16
MAIN = '22' * 16
CACHE = '33' * 16


def aligned(data):
    return data + bytes(-len(data) % 8)


def chunk(tag, body, subtype=0):
    return aligned(pack('<IIQ', tag, subtype, len(body)) + body)


def entry(kind, level, flags, address, delta, body):
    return aligned(pack('<BBHIQIHH', kind, level, flags, address, 7, delta, 0, len(body)) + body)


def stored_chunkset(data):
    return b'bv4-' + pack('<I', len(data)) + data + b'bv4$'


def lz4_length(value):
    """The bytes after a token whose field is 15 (lz4_Block_format.md)."""
    return b'' if value < 15 else b'\xff' * ((value - 15) // 255) + bytes([(value - 15) % 255])


def lz4_sequence(literals, offset=None, length=0):
    token = min(len(literals), 15) << 4 | (min(length - 4, 15) if offset else 0)
    match = pack('<H', offset) + lz4_length(length - 4) if offset else b''
    return bytes([token]) + lz4_length(len(literals)) + literals + match


def lz4_block(data, before=b''):
    """A greedy encoder: 8-byte matches found again up to 65,535 bytes back, also in the block before."""
    whole, start, pos, out = before + data, len(before), len(before), b''
    while pos < len(whole) - 12:
        found = whole.rfind(whole[pos:pos + 8], max(0, pos - 65535), pos + 7)
        if found < 0:
            pos += 1
            continue
        length = 8
        while pos + length < len(whole) - 5 and whole[found + length] == whole[pos + length]:
            length += 1
        out += lz4_sequence(whole[start:pos], pos - found, length)
        pos = start = pos + length
    return out + lz4_sequence(whole[start:])


def packed_chunkset(data, split=None):
    split = split or len(data)
    out, before = b'', b''
    for part in (data[:split], data[split:]):
        if part:
            block = lz4_block(part, before)
            out += b'bv41' + pack('<II', len(part), len(block)) + block
            before += part
    return out + b'bv4$'


def make_trace(private=b'', records=None, images=b'', chunkset=stored_chunkset):
    """Four entries (log/activity/signpost/trace), or the given ones, in one chunkset.

    `private` fills the Firehose tail that the private-data offset reserves; `images` are the
    16-byte image entries of the process.
    """
    header = (pack('<II', 125, 3) + bytes(32) + pack('<IIQ', 0x6100, 8, 1000)
              + pack('<II', 0x6101, 56) + bytes(56) + pack('<II', 0x6102, 24)
              + bytes.fromhex(BOOT) + bytes(8) + pack('<II', 0x6103, 48) + bytes(48))
    uuids = bytes.fromhex(MAIN + CACHE)
    labels = aligned(b'example.synthetic\0fixture\0')
    process = (pack('<4HQ6I', 0, 0, 0, 1, 17, 3, 42, 501, 0, len(images) // 16, 0) + images
               + pack('<II', 1, 0) + aligned(pack('<HHH', 7, 0, 18)))
    # Two public descriptors; the format annotation on the second mandates redaction.
    items = (pack('<BB', 0x22, 2) + pack('<BBHH', 0x22, 4, 0, 3)
             + pack('<BBHH', 0x22, 4, 3, 7) + b'ok\0hidden\0')
    records = records if records is not None else b''.join((
        entry(4, 1, 0x202, 0x100, 1, pack('<IH', 0, 7) + items),
        entry(2, 1, 2, 0x120, 2, pack('<III', 55, 0x80000000, 0)),
        entry(6, 0x81, 0x204, 0x200, 3, pack('<IHQ', 0, 7, 99)),
        entry(3, 0, 2, 0x140, 4, pack('<IIBB', 0, 123, 4, 1)),
    ))
    firehose = chunk(0x6001, pack('<QI4xHH4xQ', 17, 3, 16 + len(records), 0x1000 - len(private), 1000)
                     + records + private)
    catalog = (pack('<8HQ', 32, 32 + len(labels), 1, 32 + len(labels) + len(process),
                    1, 0, 0, 0, 1000) + uuids + labels + process
               + pack('<QQIIII', 1001, 1004, len(firehose), 0x100, 0, 0))
    return (chunk(0x1000, header, 0x11) + chunk(0x600b, catalog, 0x11)
            + chunk(0x600d, chunkset(firehose)))
