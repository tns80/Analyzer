"""Private test-controller watchdog, separate from product 2s/10s/3s clocks.

The existing 15s observation watchdog measures silence, not total transport
drain time. Only a new valid worker frame advances it; leases/duplicate frames
cannot keep an unresponsive host alive. No product budget is changed.
"""
class ObservationWatchdog:
    def __init__(self, started, seconds=15):
        self.last_progress = started
        self.seconds = seconds
        self.sequence = 0

    def observe(self, at, sequence):
        if sequence > self.sequence:
            self.sequence = sequence
            self.last_progress = at

    def expired(self, at):
        return at - self.last_progress >= self.seconds
