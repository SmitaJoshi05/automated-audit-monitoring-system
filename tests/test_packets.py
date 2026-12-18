"""Exercise actual Scapy packet parsing without opening a capture socket."""
import unittest
from unittest.mock import patch
import os
try:
    from scapy.all import IP, IPv6, TCP, UDP, ICMP, Raw
except PermissionError:
    if os.getenv("AIMMS_REQUIRE_SCAPY_TESTS") == "1":
        raise
    LAYERS = None
else:
    LAYERS = (IP, IPv6, TCP, UDP)
from sniffer.sniffer import packet_event
from aggregation.aggregator import aggregate_cycle
from datetime import datetime, timezone
from uuid import UUID

@unittest.skipIf(LAYERS is None, "Sandbox denies Scapy interface discovery")
class PacketTests(unittest.TestCase):
    def test_serialized_ipv4_tcp_syn_and_payload_privacy(self):
        packet = IP(bytes(IP(src="192.0.2.10", dst="192.0.2.20")/TCP(dport=443, flags="S")/Raw(b"synthetic-private-payload")))
        with patch("scapy.all.sniff", side_effect=AssertionError("capture forbidden")):
            event = packet_event(packet, set(), set(), LAYERS)
        self.assertEqual(event["packet_length"], len(bytes(packet)))
        self.assertTrue(event["connection_attempt"])
        self.assertEqual(event["port"], 443)
        self.assertEqual(UUID(event["event_id"]).version, 4)
        self.assertNotIn("synthetic-private-payload", str(event))
        self.assertEqual(set(event), {"event_id","source_ip","dest_ip","port","protocol","timestamp","packet_length","connection_attempt"})

    def test_tcp_replies_and_established_traffic_not_attempts(self):
        for flags in ("SA", "A", "PA", "R", "F"):
            packet = IP(src="192.0.2.10", dst="192.0.2.20")/TCP(dport=443, flags=flags)
            self.assertFalse(packet_event(packet,set(),set(),LAYERS)["connection_attempt"])

    def test_ipv6_udp_and_filters(self):
        packet = IPv6(src="2001:db8::1", dst="2001:db8::2")/UDP(dport=53)/Raw(b"fixture")
        event = packet_event(packet,set(),{53},LAYERS)
        self.assertEqual((event["source_ip"],event["protocol"],event["packet_length"]),("2001:db8::1","UDP",len(bytes(packet))))
        self.assertIsNone(packet_event(packet,{"2001:db8::1"},set(),LAYERS))
        self.assertIsNone(packet_event(packet,set(),{443},LAYERS))
        self.assertIsNone(packet_event(IP(src="192.0.2.1",dst="192.0.2.2")/ICMP(),set(),set(),LAYERS))
        self.assertIsNone(packet_event(IP(src="192.0.2.1",dst="192.0.2.2")/UDP(dport=0),set(),set(),LAYERS))

class AggregatorRecoveryTests(unittest.TestCase):
    def test_aggregation_failure_rolls_back_and_closes_cursor(self):
        from unittest.mock import MagicMock
        db = MagicMock()
        cursor = db.cursor.return_value
        cursor.fetchone.return_value = [datetime(2026,1,1,12,2)]
        def execute(sql, args=()):
            if "INSERT INTO traffic_summary" in sql:
                raise RuntimeError("fixture transaction failure")
        cursor.execute.side_effect = execute
        with self.assertRaises(RuntimeError):
            aggregate_cycle(db,datetime(2026,1,1,12,3,45,tzinfo=timezone.utc))
        db.rollback.assert_called_once()
        db.commit.assert_not_called()
        cursor.close.assert_called_once()
        self.assertFalse(any("UPDATE worker_checkpoints SET" in call.args[0] for call in cursor.execute.call_args_list))
