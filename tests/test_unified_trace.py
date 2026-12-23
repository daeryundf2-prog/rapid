import random
import struct
import unittest
from unittest.mock import patch

from rapidtriage.artifacts.unified_trace import parse_trace
from tests.unified_trace_fixture import (
    BOOT,
    CACHE,
    MAIN,
    chunk,
    entry,
    make_trace,
    packed_chunkset,
)


def resolve(kind, uuid, address):
    templates = {
        ('uuidtext', MAIN, 0x100): '%{public}s / %{private}s',
        ('uuidtext', MAIN, 0x120): 'activity',
        ('dsc', CACHE, 0x200): 'begin',
        ('uuidtext', MAIN, 0x140): 'value %u',
    }
    return templates.get((kind, uuid, address), ''), 'synthetic-process' if uuid == MAIN else ''


def decode(data, resolver=resolve):
    return list(parse_trace(data, resolver, lambda boot, ticks: ''))


class UnifiedTraceTests(unittest.TestCase):
    def test_real_wire_layout_four_kinds(self):
        data = make_trace()
        events = list(parse_trace(data, resolve, lambda boot, tick: f'{boot}:{tick}'))
        self.assertEqual([r['event_type'] for r in events], ['log', 'activity', 'signpost', 'trace'])
        self.assertEqual([r['message'] for r in events], ['ok / <private>', 'activity', 'begin', 'value 123'])
        self.assertEqual([r['continuous_time'] for r in events], list(range(1001, 1005)))
        self.assertEqual([r['timestamp'] for r in events], [f'{BOOT}:{t}' for t in range(1001, 1005)])
        self.assertEqual([data[r['offset']] for r in events], [4, 2, 6, 3])
        self.assertTrue(all(r['process'] == 'synthetic-process' and r['pid'] == 42 for r in events))
        self.assertEqual((events[0]['subsystem'], events[2]['category']), ('example.synthetic', 'fixture'))
        self.assertEqual((events[1]['activity_id'], events[2]['signpost_id']), (55, 99))
        self.assertNotIn('hidden', repr(events))

    def test_missing_sidecars_preserve_raw_ticks_without_wall_clock(self):
        rows = decode(make_trace(), lambda *_: ('', ''))
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(r['message_status'] == 'missing-format' and 'timestamp' not in r for r in rows))
        self.assertEqual(rows[2]['continuous_time'], 1003)

    def test_private_descriptor_is_always_redacted_and_unknown_conversions_fail_closed(self):
        data = bytearray(make_trace())
        offset = decode(data)[0]['offset']
        data[offset + 24 + 6 + 2] = 0x21
        self.assertEqual(decode(data)[0]['message'], '<private> / <private>')
        unsafe = lambda *args: ('%*s %{private}s', '') if args[-1] == 0x100 else resolve(*args)
        first = decode(data, unsafe)[0]
        self.assertEqual((first['message'], first['message_status']), ('', 'unsupported-format-conversion'))

    def test_corrupt_bodies_are_counted_once_per_chunk(self):
        data = bytearray(make_trace())
        rows = decode(data)
        data[rows[0]['offset'] + 24 + 6 + 2 + 2:rows[0]['offset'] + 24 + 6 + 2 + 4] = b'\xff\xff'
        struct.pack_into('<H', data, rows[2]['offset'] + 22, 0xffff)
        diagnostics = [r for r in decode(data) if 'diagnostic' in r]
        self.assertEqual([d['offset'] for d in diagnostics], [rows[0]['offset'], rows[2]['offset']])
        self.assertEqual(sum(d['damaged_chunk_count'] for d in diagnostics), 1)

    def test_catalog_and_padding_damage_count_as_one_chunk(self):
        body, padding = decode(chunk(0x600b, b'x')[:-1] + b'\x01')
        self.assertEqual((body['diagnostic'], body['offset'], body['damaged_chunk_count']),
                         ('damaged-catalog', 0, 1))
        self.assertEqual((padding['diagnostic'], padding['offset'], padding['chunk_offset'],
                          padding['damaged_chunk_count']), ('damaged-chunk-padding', 17, 0, 0))

    def test_compressed_and_malformed_chunksets_allow_later_records(self):
        compressed = chunk(0x600d, b'ZBM\x09' + struct.pack('<I', 6) + b'abcdef')
        bad = chunk(0x600d, b'bv4-' + struct.pack('<I', 50))
        rows = decode(compressed + bad + make_trace())
        self.assertEqual([(r['diagnostic'], r['offset']) for r in rows[:2]],
                         [('unsupported-chunkset', 0), ('damaged-chunkset', len(compressed))])
        self.assertEqual(len(rows[2:]), 4)
        self.assertEqual(rows[-1]['message'], 'value 123')

    def test_lz4_chunksets(self):
        """Apple COMPRESSION_LZ4: bv41 blocks up to bv4$; a block may repeat bytes of the block before it."""
        plain = decode(make_trace())
        for split in (None, 60):
            data = make_trace(chunkset=lambda body, split=split: packed_chunkset(body, split))
            rows = decode(data)
            chunkset = data.index(struct.pack('<II', 0x600d, 0))
            self.assertEqual([r['message'] for r in rows], ['ok / <private>', 'activity', 'begin', 'value 123'])
            self.assertEqual({r['offset'] for r in rows}, {chunkset})
            start = make_trace().index(b'bv4-') + 8
            self.assertEqual([r['unpacked_offset'] + start for r in rows], [r['offset'] for r in plain])
        damaged = bytearray(data)
        damaged[data.index(b'bv41') + 4] ^= 1
        self.assertEqual(decode(damaged), [{'diagnostic': 'damaged-chunkset', 'offset': chunkset, 'damaged_chunk_count': 1}])
        with patch('rapidtriage.artifacts.unified_trace.MAX_CHUNKSET_BYTES', 100):
            self.assertEqual(decode(data), [{'diagnostic': 'chunkset-size-limit', 'offset': chunkset}])

    def message(self, template, *items, pool=b''):
        """One public log entry; each item is ``(kind, stored bytes)`` as clang's os_log builtin lays them out."""
        body = struct.pack('<IBB', 0, 0, len(items)) + b''.join(bytes([kind, len(data)]) + data for kind, data in items) + pool
        row, = decode(make_trace(records=entry(4, 0x10, 2, 0x100, 1, body)), lambda *_: (template, '/lib/x'))
        return row['message'], row['message_status'], row.get('uninterpreted_annotations')

    def test_conversions_and_annotations(self):
        whole = struct.pack('<HH', 0, 16)
        number = (0x02, struct.pack('<i', -7))
        cases = [
            (('%d of %05d|%-4u|%#x|%hhu', number, number, (0, b'\x05'), (0, b'\xff\0'), (0, b'\x01\x01\0\0')), 'rendered', '-7 of -0007|5   |0xff|1'),
            (('%.2f %g', (0, struct.pack('<d', 1.005)), (0, struct.pack('<d', 0.75))), 'rendered', '1.00 0.75'),
            (('%.*f', (0, struct.pack('<i', 1)), (0, struct.pack('<d', 2.25))), 'rendered', '2.2'),
            (('%{BOOL}d %{public,bool}d', (0, b'\1\0\0\0'), (2, b'\0\0\0\0')), 'rendered', 'YES false'),
        ]
        for arguments, status, text in cases:
            self.assertEqual(self.message(*arguments), (text, status, None))
        self.assertEqual(self.message('%{public,errno}d', number), ('-7', 'rendered', ['errno']))
        self.assertEqual(self.message('%{public}.3s', (0x12, struct.pack('<i', 3)), (0x22, struct.pack('<HH', 0, 6)), pool=b'abcdef')[0], 'abc')
        uuid = bytes.fromhex(MAIN)
        self.assertEqual(self.message('%{public,uuid_t}.16P', (0x12, struct.pack('<i', 16)), (0x32, whole), pool=uuid)[0],
                         '22222222-2222-2222-2222-222222222222')
        self.assertEqual(self.message('%{mask.hash}s', (0xF2, whole), pool=uuid)[0], "<mask.hash: 'IiIiIiIiIiIiIiIiIiIiIg=='>")
        self.assertEqual(self.message('%{private}s %d', (0x21, bytes(4)), number)[0], '<private> -7')
        self.assertEqual(self.message('%d %d', number), ('', 'missing-argument', None))

    def test_text_that_the_writer_cut_is_no_damage(self):
        self.assertEqual(self.message('%{public}s', (0x22, struct.pack('<HH', 0, 0xF800)), pool=b'abc'),
                         ('abc', 'rendered-truncated', None))

    def test_absolute_format_address(self):
        """libyal aul: the code address, with its upper 16 bits after it, lies in one of the images of the process."""
        images = struct.pack('<IIHIH', 0x1000, 0, 0, 0x90000000, 0xFF7F) + struct.pack('<IIHIH', 0x1000, 0, 1, 0x90001000, 0xFF7F)
        body = struct.pack('<IH', 0x90001010, 0xFF7F) + bytes(2)
        seen = []

        def resolver(kind, uuid, address):
            seen.append((kind, uuid, address))
            return ('kext', '/kext/b') if uuid == CACHE else ('', '')
        row, = decode(make_trace(records=entry(4, 0x11, 8, 0x100, 1, body), images=images), resolver)
        self.assertEqual((row['message'], row['library'], row['log_level']), ('kext', '/kext/b', 'fault'))
        self.assertIn(('uuidtext', CACHE, 0x100), seen)

    def test_frame_footer_and_lengths(self):
        for body in (b'bv4-' + struct.pack('<I', 0), b'bv4-' + struct.pack('<I', 0) + b'end!',
                     b'bv41' + struct.pack('<II', 4, 99) + b'abcdbv4$',
                     b'bv41' + struct.pack('<II', 4, 4) + b'abcdBAD!'):
            with self.subTest(body=body):
                result, = decode(chunk(0x600d, body))
                self.assertEqual(result, {'diagnostic': 'damaged-chunkset', 'offset': 0, 'damaged_chunk_count': 1})

    def test_alignment_and_nonzero_remnant_are_cited(self):
        data = bytearray(make_trace())
        last = decode(data)[-1]
        data[last['offset']] = 0
        remnant = decode(data)[-1]
        self.assertEqual(remnant['diagnostic'], 'unparsed-firehose-remnant')
        self.assertEqual(remnant['offset'], last['offset'])
        data[last['offset']:last['offset'] + remnant['length']] = bytes(remnant['length'])
        self.assertEqual(len(decode(data)), 3)
        # A stream may stop inside its final alignment, but present alignment bytes must be zero.
        self.assertEqual(decode(data[:-4]), decode(data))
        data[-1] = 1
        self.assertEqual(decode(data)[-1]['diagnostic'], 'damaged-chunk-padding')

    def test_public_size_never_reaches_stored_private_bytes(self):
        items = struct.pack('<BBBBHH', 0x02, 1, 0x22, 4, 0, 7) + b'secret\0'
        tail = entry(4, 0, 2, 0x150, 5, struct.pack('<I', 0) + items)
        resolver = lambda *args: ('%{public}s', '') if args[-1] == 0x150 else resolve(*args)
        data = bytearray(make_trace(private=tail))
        self.assertEqual(len(decode(data, resolver)), 4)
        firehose = data.index(struct.pack('<I', 0x6001))
        size, private = struct.unpack_from('<HH', data, firehose + 32)
        for field, value in ((0, size + len(tail)), (2, size - 8)):
            with self.subTest(field=field):
                damaged = bytearray(data)
                struct.pack_into('<H', damaged, firehose + 32 + field, value)
                rows = decode(damaged, resolver)
                self.assertEqual(rows, [{'diagnostic': 'damaged-firehose', 'offset': firehose,
                                         'damaged_chunk_count': 1}])
        self.assertEqual(private, 0x1000 - len(tail))

    def test_message_bound_applies_to_assembled_output(self):
        with patch('rapidtriage.artifacts.unified_trace.MAX_TEXT', 24):
            def resolver(kind, uuid, address):
                if address == 0x100:
                    return 'padding of 16 = %s%s', ''
                return resolve(kind, uuid, address)
            event = decode(make_trace(), resolver)[0]
            self.assertEqual((event['message'], event['message_status']), ('padding of 16 = okhidden', 'rendered'))
        with patch('rapidtriage.artifacts.unified_trace.MAX_TEXT', 23):
            event = decode(make_trace(), resolver)[0]
            self.assertEqual((event['message'], event['message_status']), ('', 'unsupported-message-length'))

    def test_malformed_catalog_clears_previous_process_mapping(self):
        data = make_trace()
        split = data.index(struct.pack('<II', 0x600d, 0))
        rows = decode(data[:split] + chunk(0x600b, bytes(5)) + data[split:])
        self.assertEqual(rows[0]['diagnostic'], 'damaged-catalog')
        self.assertTrue(all(r['pid'] is None and r['message_status'] == 'missing-format' for r in rows[1:]))

    def test_limits_cite_first_omitted_unit(self):
        data = make_trace()
        expected = decode(data)
        with patch('rapidtriage.artifacts.unified_trace.MAX_ROWS', 2):
            self.assertEqual(decode(data)[-1], {'diagnostic': 'trace-row-limit', 'offset': expected[2]['offset']})
        with patch('rapidtriage.artifacts.unified_trace.MAX_CHUNKS', 3):
            self.assertEqual(decode(data)[-1]['diagnostic'], 'chunk-limit')
        with patch('rapidtriage.artifacts.unified_trace.MAX_TRACE_BYTES', len(data) - 1):
            self.assertEqual(decode(data), [{'diagnostic': 'trace-byte-limit', 'offset': 0}])

    def test_deterministic_truncations_and_bit_damage(self):
        rng = random.Random(71)
        for data in (make_trace(), make_trace(chunkset=packed_chunkset)):
            self.damage(data, rng)

    def damage(self, data, rng):
        for stop in range(len(data)):
            rows = decode(data[:stop])
            self.assertTrue(all(0 <= r['offset'] <= stop for r in rows))
        for _ in range(300):
            damaged = bytearray(data)
            for _ in range(1 + rng.randrange(6)):
                damaged[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
            rows = decode(damaged)
            self.assertTrue(all(0 <= r['offset'] < len(data) for r in rows))
