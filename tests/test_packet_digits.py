import unittest

from packet_evidence import parse_tcpdump


class PacketDigitsTests(unittest.TestCase):
    def test_confusable_and_oversized_fields_have_line_diagnostics(self):
        packet = "12:00:00 IP 127.0.0.1.12 > 127.0.0.1.34: Flags [S.], seq 56, ack 78"
        for marker in (".12 ", ".34:", "seq 56", "ack 78"):
            for value in ("９", "٥", "9" * 5000):
                bad = packet.replace(marker, marker.replace(marker.strip(". :")[-2:], value))
                with self.subTest(marker=marker, size=len(value)):
                    with self.assertRaisesRegex(ValueError, "invalid TCP .* at line 2"):
                        parse_tcpdump("# fixture\n" + bad)

    def test_leading_zeroes_do_not_change_bounds(self):
        zeros = "0" * 5000
        event, = parse_tcpdump(
            f"12:00:00 IP 127.0.0.1.{zeros}65535 > 127.0.0.1.1: Flags [S.], "
            f"seq {zeros}4294967295, ack {zeros}"
        )
        self.assertEqual(event["source_port"], 65535)
        self.assertEqual(event["sequence_number"], 4294967295)
        self.assertEqual(event["acknowledgement_number"], 0)
