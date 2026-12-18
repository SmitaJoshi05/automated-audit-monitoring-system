"""Bounded in-memory batch queue. A failed batch stays at the head until success or explicit drop."""
import queue
import threading
import time

class BatchDelivery:
    def __init__(self, send, capacity=2000, batch_size=20, attempts=5, pause=time.sleep, report=print):
        self.pending = queue.Queue(maxsize=capacity)
        self.send = send
        self.batch_size = batch_size
        self.attempts = attempts
        self.pause = pause
        self.report = report
        self.dropped = 0
        self.stop = threading.Event()

    def enqueue(self, event):
        try:
            self.pending.put_nowait(event)
            return True
        except queue.Full:
            self.dropped += 1
            if self.dropped == 1 or self.dropped % 100 == 0:
                self.report(f"[sniffer] queue overflow; dropped {self.dropped} events")
            return False

    def deliver(self, batch):
        for attempt in range(self.attempts):
            try:
                status = self.send(batch)
                if 200 <= status < 300:
                    return True
                if status != 429 and status < 500:
                    break
            except Exception:
                pass
            if attempt + 1 < self.attempts:
                self.pause(min(30, 2 ** attempt))
        self.dropped += len(batch)
        self.report(f"[sniffer] dropped {len(batch)} events after delivery failure")
        return False

    def run(self):
        while not self.stop.is_set() or not self.pending.empty():
            try:
                first = self.pending.get(timeout=0.25)
            except queue.Empty:
                continue
            batch = [first]
            deadline = time.monotonic() + 2
            while len(batch) < self.batch_size and not self.stop.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    batch.append(self.pending.get(timeout=min(remaining, 0.25)))
                except queue.Empty:
                    continue
            self.deliver(batch)
            for _ in batch:
                self.pending.task_done()
