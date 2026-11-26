"""Fault record length, publication validity, field order and counter rollover."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from decode_fault_latch import decode


class FaultLatchDecodeTest(unittest.TestCase):
    def test_empty_record(self):
        result = decode(bytes(144))
        self.assertFalse(result['valid'])
        self.assertEqual(result['reason_name'], 'unused')

    def test_length(self):
        for length in (0, 140, 148):
            with self.subTest(length=length), self.assertRaises(ValueError):
                decode(bytes(length))

    def test_reason_and_rollover(self):
        words = list(range(36))
        words[:5] = [0x464c5431, 1, 7, 3, 0xfffffffe]
        words[11:15] = [0xfffffffe, 0xffffffff, 2, 2]
        words[17] = 0x0803
        result = decode(struct.pack('<36I', *words))
        self.assertTrue(result['valid'])
        self.assertEqual(result['reason_name'], 'wait_packet_timeout')
        self.assertEqual(result['wait_ticks'], 5)
        self.assertEqual(result['channel_command_delta'], 4)
        self.assertEqual(result['channel_packet_delta'], 3)
        self.assertEqual(result['rx_queued'], 3)
        self.assertEqual(result['tx_command_slots_free'], 8)
        self.assertEqual(result['descriptor'], [f'0x{x:08x}' for x in range(28, 36)])
        self.assertEqual(result['ppe1_glo'], '0x0000001b')

    def test_invalid_publication_and_unknown_reason(self):
        words = [0] * 36
        for magic, version in ((0, 1), (0x464c5431, 2), (0xdeadbeef, 1)):
            words[:3] = [magic, version, 99]
            result = decode(struct.pack('<36I', *words))
            self.assertFalse(result['valid'])
            self.assertEqual(result['reason_name'], 'unknown')


if __name__ == '__main__':
    unittest.main()
