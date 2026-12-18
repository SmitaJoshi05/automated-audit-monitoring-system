import unittest
from datetime import datetime, timezone
from sniffer.delivery import BatchDelivery
from sniffer.sniffer import capture_config, packet_event
from types import SimpleNamespace
from aggregation.aggregator import closed_end, aggregate_cycle
from unittest.mock import patch
class DeliveryTests(unittest.TestCase):
    def test_retry_preserves_event_identity(self):
        payloads = []
        def send(batch):
            payloads.append(batch)
            return 503 if len(payloads)==1 else 201
        delivery=BatchDelivery(send,pause=lambda _:None,report=lambda _:None)
        original=[{"event_id":"fixture"}]
        self.assertTrue(delivery.deliver(original))
        self.assertEqual(payloads,[original,original])
    def test_permanent_rejection_and_overflow(self):
        delivery=BatchDelivery(lambda _:400,capacity=1,pause=lambda _:None,report=lambda _:None)
        self.assertTrue(delivery.enqueue({"event_id":"a"}))
        self.assertFalse(delivery.enqueue({"event_id":"b"}))
        self.assertFalse(delivery.deliver([{"event_id":"a"}]))
        self.assertEqual(delivery.dropped,2)
    def test_capture_ports_config(self):
        with patch.dict("os.environ",{"AIMMS_MONITORED_PORTS":""}):
            self.assertEqual(capture_config()[1],set())
        with patch.dict("os.environ",{"AIMMS_MONITORED_PORTS":"22,443"}):
            self.assertEqual(capture_config()[1],{22,443})
        with patch.dict("os.environ",{"AIMMS_MONITORED_PORTS":"0"}):
            with self.assertRaises(ValueError):capture_config()
    def test_packet_metadata_and_tcp_response_filter(self):
        class Packet:
            def __init__(self, layers):self.layers=layers
            def haslayer(self,key):return key in self.layers
            def __getitem__(self,key):return self.layers[key]
        class IPMetadata:
            src="192.0.2.1"
            dst="192.0.2.2"
            def __bytes__(self):return bytes(40)
        layers=("IP","IPv6","TCP","UDP")
        pkt=Packet({"IP":IPMetadata(),"TCP":SimpleNamespace(dport=22,flags=2)})
        meta=packet_event(pkt,set(),set(),layers)
        self.assertEqual(meta["packet_length"],40)
        self.assertTrue(meta["connection_attempt"])
        self.assertEqual(meta["port"],22)
        pkt.layers["TCP"].flags=18
        self.assertFalse(packet_event(pkt,set(),set(),layers)["connection_attempt"])
        self.assertIsNone(packet_event(pkt,{"192.0.2.1"},set(),layers))
        self.assertIsNone(packet_event(pkt,set(),{443},layers))
    def test_ipv6_udp_metadata(self):
        class IPv6Metadata:
            src="2001:db8::1"
            dst="2001:db8::2"
            def __bytes__(self):return bytes(48)
        class Packet(dict):
            def haslayer(self,key):return key in self
        event=packet_event(Packet(IPv6=IPv6Metadata(),UDP=SimpleNamespace(dport=53)),set(),set(),("IP","IPv6","TCP","UDP"))
        self.assertEqual(event["source_ip"],"2001:db8::1")
        self.assertEqual(event["protocol"],"UDP")
        self.assertTrue(event["connection_attempt"])
    def test_completed_window(self):
        self.assertEqual(closed_end(datetime(2026,1,1,12,3,15,tzinfo=timezone.utc)),datetime(2026,1,1,12,2))
    def test_aggregator_commit_and_checkpoint(self):
        class FakeDB:
            def __init__(self): self.next=None;self.commits=0;self.calls=[]
            def cursor(self):return self
            def start_transaction(self):pass
            def execute(self,sql,args=()):
                self.calls.append((sql,args))
                if sql.startswith("INSERT INTO worker_checkpoints") and self.next is None:self.next=args[0]
                if sql.startswith("UPDATE worker_checkpoints"):self.next=args[0]
            def fetchone(self):return [self.next]
            def commit(self):self.commits+=1
            def rollback(self):raise AssertionError("unexpected rollback")
            def close(self):pass
        db=FakeDB()
        now=datetime(2026,1,1,12,3,45,tzinfo=timezone.utc)
        self.assertEqual(aggregate_cycle(db,now),1)
        self.assertEqual(aggregate_cycle(db,now),0)
        self.assertEqual(len([sql for sql,_ in db.calls if "INSERT INTO traffic_summary" in sql]),1)
        self.assertIn("FROM network_events",next(sql for sql,_ in db.calls if "INSERT INTO traffic_summary" in sql))
if __name__=="__main__":unittest.main()
