"""Offline tracev3 decoder. ``offset`` is a physical input byte; a record inside a compressed chunkset cites the
chunkset there and its own place in the unpacked bytes as ``unpacked_offset``."""
from __future__ import annotations

import base64
import re
import struct
import uuid
from dataclasses import dataclass, field
from io import StringIO

from ._lz4 import WINDOW_BYTES, decode_lz4_block

MAX_TRACE_BYTES = 64 * 1024 * 1024
MAX_CHUNKS = 8192
MAX_ROWS = 50_000
MAX_CHUNKSET_BYTES = 8 * 1024 * 1024
MAX_TEXT = 4096
KINDS = {2: 'activity', 3: 'trace', 4: 'log', 6: 'signpost'}
LOG_LEVELS = {0: 'default', 1: 'info', 2: 'debug', 0x10: 'error', 0x11: 'fault'}


def _damaged(reason, offset, *, chunk_offset=None):
    row = {'diagnostic': reason, 'offset': offset, 'damaged_chunk_count': 1}
    if chunk_offset is not None:
        row['chunk_offset'] = chunk_offset
    return row


class _Cursor:
    """Read only inside the current record or subsection."""
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        end = self.pos + size
        if end > len(self.data):
            raise ValueError('truncated-record')
        start, self.pos = self.pos, end
        return self.data[start:end]

    def integer(self, size):
        return int.from_bytes(self.take(size), 'little')


@dataclass
class _Process:
    main: str = ''
    cache: str = ''
    pid: int | None = None
    labels: dict = field(default_factory=dict)
    # WHY: format of a catalog image entry: load address, size and UUID of each image of the process.
    images: list = field(default_factory=list)

    def image(self, address):
        """UUID of the image that holds an absolute address."""
        return next((name for start, size, name in self.images if start <= address < start + size), '')


def _catalog(data):
    strings, processes, count, subchunks = struct.unpack_from('<4H', data)
    if strings % 16 or not 0 <= strings <= processes <= subchunks <= len(data) - 24:
        raise ValueError('catalog-offset')
    uuids = [data[pos:pos + 16].hex() for pos in range(24, 24 + strings, 16)]
    table = bytes(data[24 + strings:24 + processes])
    reader = _Cursor(data[24 + processes:24 + subchunks])
    labels = {}

    def label(offset):
        if offset not in labels:
            end = table.find(b'\0', offset, offset + MAX_TEXT + 1)
            if end < 0:
                raise ValueError('catalog-label')
            labels[offset] = table[offset:end].decode('utf-8')
        return labels[offset]

    result = {}
    for _ in range(count):
        _, _, main, cache, proc1, proc2, pid, _, _, libraries, _ = struct.unpack(
            '<4HQ6I', reader.take(40))
        images = [(low | high << 32, size, uuids[index] if index < len(uuids) else '')
                  for size, index, low, high in struct.iter_unpack('<I4xHIH', reader.take(16 * libraries))]
        num_labels = reader.integer(4)
        reader.take(4)
        mappings = {}
        for ident, sub, cat in struct.iter_unpack('<3H', reader.take(6 * num_labels)):
            mappings[ident] = (label(sub), label(cat))
        reader.take((-6 * num_labels) % 8)
        result[proc1, proc2] = _Process(uuids[main] if main < len(uuids) else '',
                                        uuids[cache] if cache < len(uuids) else '', pid, mappings, images)
    # Validate the trailing descriptors without retaining their index arrays.
    descriptors = struct.unpack_from('<H', data, 8)[0]
    reader = _Cursor(data[24 + subchunks:])
    for _ in range(descriptors):
        reader.take(24)
        indexes = reader.integer(4)
        reader.take(2 * indexes)
        offsets = reader.integer(4)
        reader.take(2 * offsets + (-2 * (indexes + offsets)) % 8)
    return result


def _boot_uuid(data):
    if len(data) < 40:
        raise ValueError('header-prefix')
    pos = 40
    boot_uuid = ''
    # The known header fits in 208 bytes. Bound extension traversal separately
    # from the top-level/inner chunk counter.
    if len(data) > 4096:
        raise ValueError('header-size')
    while pos < len(data):
        tag, size = struct.unpack_from('<II', data, pos)
        pos += 8
        if pos + size > len(data):
            raise ValueError('header-section')
        if tag == 0x6102:
            if size < 16:
                raise ValueError('boot-section')
            boot_uuid = data[pos:pos + 16].hex()
        pos += size
    if not boot_uuid:
        raise ValueError('missing-boot-id')
    return boot_uuid


def _items(data, trace):
    """``(kind, value)`` of the arguments, and whether the writer cut the last text or data argument."""
    if not len(data):
        return [], False
    if trace:
        count = data[-1]
        if len(data) < 1 + count:
            raise ValueError('trace-argument-count')
        reader = _Cursor(data[:len(data) - 1 - count])
        sizes = data[len(reader.data):-1]
        if len(reader.data) != sum(sizes) or any(n not in (1, 2, 4, 8) for n in sizes):
            raise ValueError('trace-argument-size')
        return [('int', reader.take(n)) for n in sizes], False

    reader = _Cursor(data)
    reader.take(1)  # aggregate argument flags
    count = reader.integer(1)
    values = []
    for _ in range(count):
        kind, size = reader.take(2)
        if kind in (0x00, 0x02) and size in (1, 2, 4, 8):
            values.append(('int', reader.take(size)))
        elif kind in (0x10, 0x12) and size == 4:
            values.append(('count', int.from_bytes(reader.take(4), 'little', signed=True)))
        elif kind in (0x20, 0x22, 0x40, 0x42) and size == 4:
            values.append(('text', struct.unpack('<HH', reader.take(4))))
        elif kind in (0x30, 0x32) and size == 4:
            values.append(('data', struct.unpack('<HH', reader.take(4))))
        elif kind == 0xF2 and size == 4:
            values.append(('hash', struct.unpack('<HH', reader.take(4))))
        elif kind & 0x0F in (0x01, 0x05) and size == 4:
            # WHY: evidence privacy: these descriptors address another area. Never dereference them.
            reader.take(4)
            values.append(('private', None))
        else:
            raise NotImplementedError('argument-type')
    pool = data[reader.pos:]
    cut = False
    for index, (kind, value) in enumerate(values):
        if kind in ('text', 'data', 'hash'):
            offset, size = value
            if offset > len(pool):
                raise ValueError('argument-range')
            # WHY: format rule: an entry holds what fits into its Firehose chunk; the descriptor keeps the full size.
            cut = cut or offset + size > len(pool)
            values[index] = (kind, pool[offset:offset + size])
    return values, cut


# WHY: evidence privacy: only consume conversions we can interpret. Guessing the argument position
# after an unknown conversion could disclose an argument marked private.
_CONVERSION = re.compile(r'%(?:%|(?:\{([^}]{1,256})\})?([-+ #0]*)(\*|\d{1,4})?(\.(?:\*|\d{1,4})?)?'
                         r'(hh|ll|[hlqLztj])?([diuoxXpsPc@eEfFgG]))')
_PRIVACY = frozenset({'public', 'private', 'sensitive'})


def _render(template, args):
    """The message, unapplied annotations and whether a text argument lost bytes."""
    output = StringIO()
    cursor, arg = 0, 0
    plain = []
    cut = False

    def append(text):
        if output.tell() + len(text) > MAX_TEXT:
            raise NotImplementedError('message-length')
        output.write(text)
    while (start := template.find('%', cursor)) >= 0:
        append(template[cursor:start])
        match = _CONVERSION.match(template, start)
        if not match:
            raise NotImplementedError('format-conversion')
        cursor = match.end()
        if match[0] == '%%':
            append('%')
            continue
        annotation, flags, width, precision, modifier, conv = match.groups()
        words = [word.strip() for word in (annotation or '').split(',') if word.strip()]
        hidden = 'private' in words or 'sensitive' in words
        types = [word for word in words if word not in _PRIVACY]
        if width == '*':
            if arg >= len(args) or args[arg][0] != 'int':
                raise NotImplementedError('format-conversion')
            width = str(int.from_bytes(args[arg][1], 'little', signed=True))
            arg += 1
        if arg < len(args) and args[arg][0] == 'count':
            # WHY: format rule: C printf takes a negative precision as if none were given.
            precision = f'.{args[arg][1]}' if precision and args[arg][1] >= 0 else ''
            arg += 1
        elif precision == '.*':
            if arg >= len(args) or args[arg][0] != 'int':
                raise NotImplementedError('format-conversion')
            number = int.from_bytes(args[arg][1], 'little', signed=True)
            precision = f'.{number}' if number >= 0 else ''
            arg += 1
        if any(len(part or '') > 5 for part in (width, precision)):
            raise NotImplementedError('message-length')
        if arg >= len(args):
            if hidden:
                append('<private>')
                arg += 1
                continue
            raise LookupError('missing-argument')
        kind, value = args[arg]
        arg += 1
        if hidden or kind == 'private':
            append('<private>')
            continue
        if kind == 'hash':
            digest = base64.b64encode(value).decode('ascii')
            append(f"<mask.hash: '{digest}'>" if digest else '<mask.hash: (null)>')
            continue
        if any(word.startswith('mask') for word in words):
            raise NotImplementedError('format-annotation')
        if precision and conv in 'diuoxX':
            flags = flags.replace('0', '')
        text, known = _argument(kind, bytes(value) if kind != 'count' else b'', conv, modifier or '', types,
                                f"%{flags}{width or ''}{precision or ''}")
        if isinstance(text, bytes):
            try:
                text = text.decode('utf-8')
            except UnicodeDecodeError:
                text = text.decode('utf-8', 'replace')
                cut = True
        append(text)
        plain.extend(types if not known else ())
    append(template[cursor:])
    return output.getvalue(), plain, cut


def _argument(kind, value, conv, modifier, types, layout):
    """One public argument as text, and whether its annotation is applied."""
    if kind == 'text' and conv == 's':
        return (layout + 's').encode('ascii') % value.partition(b'\0')[0], not types
    if kind == 'text' and conv == '@':
        text = value.partition(b'\0')[0].decode('utf-8', 'replace')
        return (layout + 's') % text, not types
    if kind == 'data' and conv == 'P':
        if 'uuid_t' in types and len(value) == 16:
            return str(uuid.UUID(bytes=value)).upper(), True
        return value.hex(), not types
    if kind != 'int' or conv in 's@P':
        raise NotImplementedError('argument-conversion')
    if conv in 'eEfFgG':
        if len(value) != 8 or modifier == 'L':
            raise NotImplementedError('argument-conversion')
        return (layout + conv) % struct.unpack('<d', value)[0], not types
    width = {'hh': 1, 'h': 2}.get(modifier, len(value))
    number = int.from_bytes(value[:width], 'little', signed=conv in 'di')
    if types == ['BOOL']:
        return ('YES' if number else 'NO'), True
    if types == ['bool']:
        return ('true' if number else 'false'), True
    if conv == 'c':
        return chr(number & 0xFF), not types
    if conv == 'p':
        return hex(number), not types
    if conv == 'o' and '#' in layout:
        raise NotImplementedError('format-conversion')
    if number == 0:
        if conv in 'xX':
            layout = layout.replace('#', '')
        prefix, dot, digits = layout.partition('.')
        if dot and not int(digits or 0):
            sign = ('+' if '+' in prefix else ' ' if ' ' in prefix else '') if conv in 'di' else ''
            return (prefix + 's') % sign, not types
    return (layout + conv) % number, not types


def _message(row, proc, kind, level, flags, address, body, resolve):
    # Each activity type uses the same bits for different optional fields.
    # With an unfamiliar layout we can still cite the entry header, but cannot
    # establish which payload bytes are public arguments.
    allowed_flags = {2: 0x027f, 3: 0x000e, 4: 0x1f6f, 6: 0x9f6f}
    if flags & ~allowed_flags[kind]:
        raise NotImplementedError('entry-flags')
    reader = _Cursor(body)
    if kind == 2 and level != 3:
        row['activity_id'] = reader.integer(4)
        reader.take(4)
    if kind == 2 and flags & 0x10:
        reader.take(8)
    if kind != 3 and flags & 1:
        row['current_activity_id'] = reader.integer(4)
        reader.take(4)
    if kind != 3 and flags & 0x40:
        reader.take(4)
    if kind == 2 and flags & 0x200:
        row['other_activity_id'] = reader.integer(4)
        reader.take(4)
    if kind in (4, 6) and flags & 0x100:
        reader.take(4)
    code = reader.integer(4)
    mode = flags & 0xE
    source, image = 'uuidtext', proc.main
    if mode == 0xA and kind != 3:
        image = reader.take(16).hex()
    elif mode == 4 and not flags & 0x20 and kind != 3:
        source, image = 'dsc', proc.cache
    elif mode == 8 and not flags & 0x20 and kind != 3:
        # WHY: format rule: the code address finds the image; the format string keeps its offset in that image.
        image = proc.image(code | reader.integer(2) << 32)
    elif mode != 2:
        raise NotImplementedError('formatter-mode')

    if kind in (4, 6) and flags & 0x200:
        key = reader.integer(2)
        row['subsystem'], row['category'] = proc.labels.get(key, ('', ''))
    if kind == 6:
        row['signpost_id'] = reader.integer(8)
    if kind in (4, 6) and flags & 0x400:
        reader.take(1)
    if kind in (4, 6) and flags & 0x800:
        raise NotImplementedError('oversize-arguments')
    if kind == 6 and flags & 0x8000:
        row['signpost_name_offset'] = reader.integer(4)
    if flags & 0x1000:
        raise NotImplementedError('context-arguments')
    if address & 0x80000000:
        raise NotImplementedError('dynamic-format')
    row['format_source'] = source
    row['format_uuid'] = image
    template, library = resolve(source, image, address) if image else ('', '')
    if library:
        row['library'] = library
    if not template:
        row['message_status'] = 'missing-format'
        return
    if len(template) > MAX_TEXT:
        raise NotImplementedError('message-length')
    values, cut = _items(body[reader.pos:], kind == 3)
    row['message'], plain, partial_text = _render(template, values)
    if plain:
        row['uninterpreted_annotations'] = list(dict.fromkeys(plain))
    row['message_status'] = 'rendered-truncated' if cut or partial_text else 'rendered'


def _firehose(data, offset, processes, boot, resolve, wall_time):
    try:
        proc1, proc2, size, private, base = struct.unpack_from('<QI4xHH4xQ', data)
        # Both sizes count from the size field. Stored private bytes fill the
        # chunk tail, so a public size reaching into them is corrupt.
        if not 16 <= size <= private <= 0x1000 or 16 + size + 0x1000 - private > len(data):
            raise ValueError('public-size')
    except (struct.error, ValueError):
        yield _damaged('damaged-firehose', offset - 16)
        return
    proc = processes.get((proc1, proc2), _Process())
    process = resolve('uuidtext', proc.main, -1)[1] if proc.main else ''
    # The public region starts at the size field. The private region is never read.
    public, pos = data[:16 + size], 32
    while pos < len(public) and public[pos]:
        start = pos
        try:
            kind, level, flags, address, thread, low, high, length = struct.unpack_from(
                '<BBHIQIHH', public, start)
            end = start + 24 + length
            if end > len(public):
                raise ValueError('entry-size')
        except (struct.error, ValueError):
            yield _damaged('damaged-entry', offset + start, chunk_offset=offset - 16)
            return
        pos = end
        while pos < min(len(public), end + (-length) % 8) and public[pos] == 0:
            pos += 1
        if kind not in KINDS:
            yield {'diagnostic': 'unsupported-entry', 'offset': offset + start, 'entry_type': kind}
            continue
        ticks = base + (high << 32) + low
        row = {'event_type': KINDS[kind], 'log_type': level, 'thread_id': thread,
               'offset': offset + start, 'length': end - start,
               'continuous_time': ticks, 'boot_uuid': boot, 'pid': proc.pid,
               'process': process, 'process_uuid': proc.main,
               'subsystem': '', 'category': '', 'format_offset': address, 'message': ''}
        if kind == 4:
            row['log_level'] = LOG_LEVELS.get(level, f'unknown:{level}')
        if boot and (timestamp := wall_time(boot, ticks)):
            row['timestamp'] = timestamp
        try:
            _message(row, proc, kind, level, flags, address, public[start + 24:end], resolve)
        except NotImplementedError as exc:
            row['message_status'] = f'unsupported-{exc}'
        except LookupError:
            # WHY: evidence state: the writer stored fewer arguments than the format names; the entry itself is whole.
            row['message_status'] = 'missing-argument'
        except (ValueError, struct.error):
            row['message_status'] = 'damaged-entry'
            yield _damaged('damaged-entry', offset + start, chunk_offset=offset - 16)
        yield row
    if pos < len(public) and any(public[pos:]):
        # Type zero marks remnant data. Report its extent, never interpret or
        # emit the leftover bytes (they may belong to a different entry).
        yield {'diagnostic': 'unparsed-firehose-remnant', 'offset': offset + pos,
               'length': len(public) - pos}


def _chunks(data, base, budget):
    pos = 0
    while pos < len(data):
        start = base + pos
        if budget[0] == 0:
            yield None, None, start, {'diagnostic': 'chunk-limit', 'offset': start}
            return
        budget[0] -= 1
        if len(data) - pos < 16:
            yield None, None, start, _damaged('damaged-chunk-header', start)
            return
        tag, _, length = struct.unpack_from('<IIQ', data, pos)
        end = pos + 16 + length
        if end > len(data):
            yield None, None, start, _damaged('damaged-chunk-size', start)
            return
        yield tag, data[pos + 16:end], start, None
        # A stream may end before the alignment of its last chunk. Only
        # alignment bytes that are present must be zero.
        pos = min(end + (-length) % 8, len(data))
        if any(data[end:pos]):
            yield None, None, start, _damaged('damaged-chunk-padding', base + end, chunk_offset=start)
            return


def _chunkset(body):
    """The bytes of a chunkset's blocks, and their place in ``body`` when they are stored as they are.

    libcompression's LZ4 stream: ``bv41`` (unpacked size, stored size) and ``bv4-`` (size) blocks up to ``bv4$``.
    A block may repeat bytes of the blocks before it."""
    pos, output, first, blocks = 0, bytearray(), None, 0
    while bytes(body[pos:pos + 4]) != b'bv4$':
        magic = bytes(body[pos:pos + 4])
        size, = struct.unpack_from('<I', body, pos + 4)
        if len(output) + size > MAX_CHUNKSET_BYTES:
            raise NotImplementedError('chunkset-size-limit')
        if magic == b'bv4-':
            first, stored = pos + 8, size
            block = body[first:first + stored]
        elif magic == b'bv41':
            first, stored = pos + 12, struct.unpack_from('<I', body, pos + 8)[0]
            block = body[first:first + stored]
            if len(block) == stored:
                block = decode_lz4_block(block, size, bytes(output[-WINDOW_BYTES:]))
        else:
            raise ValueError('block-marker')
        if len(block) != size:
            raise ValueError('block-size')
        output += block
        pos, blocks = first + stored, blocks + 1
    if pos + 4 != len(body) or not blocks:
        raise ValueError('chunkset-footer')
    if blocks == 1 and body[:4] == b'bv4-':
        return body[first:first + size], first
    return memoryview(bytes(output)), None


def _inner_chunks(data, base, budget, processes, boot, resolve, wall_time):
    skipped = {}
    for inner, payload, location, error in _chunks(data, base, budget):
        if error:
            yield error
        elif inner == 0x6001:
            yield from _firehose(payload, location + 16, processes, boot, resolve, wall_time)
        elif inner in skipped:
            skipped[inner]['chunk_count'] += 1
        else:
            skipped[inner] = {'diagnostic': 'unsupported-inner-chunk', 'offset': location, 'chunk_tag': inner,
                              'chunk_count': 1}
    yield from skipped.values()


def _decode(data, resolve, wall_time):
    processes, boot = {}, ''
    budget = [MAX_CHUNKS]
    for tag, body, offset, error in _chunks(memoryview(data), 0, budget):
        if error:
            yield error
        elif tag == 0x1000:
            processes, boot = {}, ''
            try:
                boot = _boot_uuid(body)
            except (ValueError, struct.error):
                yield _damaged('damaged-header', offset)
        elif tag == 0x600b:
            processes = {}
            try:
                processes = _catalog(body)
            except (ValueError, struct.error):
                yield _damaged('damaged-catalog', offset)
        elif tag == 0x600d:
            magic = bytes(body[:4])
            if len(magic) == 4 and magic[:3] != b'bv4':
                yield {'diagnostic': 'unsupported-chunkset', 'offset': offset, 'codec': magic.hex()}
                continue
            try:
                unpacked, first = _chunkset(body)
            except NotImplementedError as exc:
                yield {'diagnostic': str(exc), 'offset': offset}
                continue
            except (ValueError, struct.error):
                yield _damaged('damaged-chunkset', offset)
                continue
            rows = _inner_chunks(unpacked, 0 if first is None else offset + 16 + first,
                                 budget, processes, boot, resolve, wall_time)
            for row in rows:
                if first is None:
                    row['unpacked_offset'], row['offset'] = row['offset'], offset
                    if 'chunk_offset' in row:
                        row['unpacked_chunk_offset'], row['chunk_offset'] = row['chunk_offset'], offset
                yield row
            if budget[0] == 0:
                return
        else:
            yield {'diagnostic': 'unsupported-chunk', 'offset': offset, 'chunk_tag': tag}


def parse_trace(data: bytes, resolve, wall_time):
    """Yield independently citable events and diagnostics for one bounded trace."""
    if len(data) > MAX_TRACE_BYTES:
        yield {'diagnostic': 'trace-byte-limit', 'offset': 0}
        return
    if not data:
        yield _damaged('damaged-chunk-header', 0)
        return
    damaged_chunks = set()
    for index, row in enumerate(_decode(data, resolve, wall_time)):
        if index >= MAX_ROWS:
            yield {'diagnostic': 'trace-row-limit', 'offset': row['offset']}
            return
        if 'damaged_chunk_count' in row:
            origin = (row.get('chunk_offset', row['offset']),
                      row.get('unpacked_chunk_offset', row.get('unpacked_offset')))
            row['damaged_chunk_count'] = int(origin not in damaged_chunks)
            damaged_chunks.add(origin)
        yield row
