"""Idempotent completed-minute summaries of the actual network_events ingestion table."""
import os
import time
import sys
from pathlib import Path
if not __package__:
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from config.environment import load_environment, DB_KEYS, database_settings
from datetime import datetime, timezone, timedelta

UPSERT = """
INSERT INTO traffic_summary(src_ip,window_start,packet_count,total_bytes,known_byte_packets,unique_ports)
SELECT source_ip,%s,COUNT(*),COALESCE(SUM(packet_length),0),COUNT(packet_length),COUNT(DISTINCT port)
FROM network_events WHERE timestamp >= %s AND timestamp < %s GROUP BY source_ip
ON DUPLICATE KEY UPDATE packet_count=VALUES(packet_count),total_bytes=VALUES(total_bytes),
 known_byte_packets=VALUES(known_byte_packets),unique_ports=VALUES(unique_ports)
"""
def closed_end(now):
    return (now - timedelta(seconds=30)).replace(second=0, microsecond=0, tzinfo=None)

def aggregate_cycle(db, now=None, max_windows=10):
    end = closed_end(now or datetime.now(timezone.utc))
    processed = 0
    for _ in range(max_windows):
        cursor = db.cursor()
        try:
            db.start_transaction()
            # Initialize checkpoint atomically before obtaining the row lock.
            cursor.execute("INSERT INTO worker_checkpoints(worker_name,next_window) VALUES ('aggregator',%s) ON DUPLICATE KEY UPDATE worker_name=worker_name", (end-timedelta(minutes=1),))
            cursor.execute("SELECT next_window FROM worker_checkpoints WHERE worker_name='aggregator' FOR UPDATE")
            start = cursor.fetchone()[0]
            finish = start + timedelta(minutes=1)
            if finish > end:
                db.commit()
                break
            cursor.execute(UPSERT, (start, start, finish))
            cursor.execute("UPDATE worker_checkpoints SET next_window=%s WHERE worker_name='aggregator'", (finish,))
            db.commit()
            processed += 1
        except Exception:
            db.rollback()
            raise
        finally:
            cursor.close()
    return processed

def connect():
    import mysql.connector
    return mysql.connector.connect(**database_settings())

def main():
    load_environment(DB_KEYS)
    database_settings()  # fail fast on configuration, before retrying transient DB failures
    while True:
        db = None
        try:
            db = connect()
            print("[aggregator] completed windows:", aggregate_cycle(db))
        except Exception:
            print("[aggregator] processing failed; retrying")
        finally:
            if db is not None:
                db.close()
        time.sleep(30)

if __name__ == "__main__":
    main()
