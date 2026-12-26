import math
import protocol


# Local peer state kept by client/server. Solution 2 sends this state through
# protocol.PeerRecord instead of pickling the whole peer_details object.
class peer_details:
    def __init__(self, ip, port, latest_bitmap=0, latest_rtt=float('inf'), id=-1, done=False):  #TODO: make it so done close all threads in client but listen thread
        self.id = id
        self.address = (ip, port)
        self.latest_bitmap = latest_bitmap
        self.latest_rtt = latest_rtt
        self.done = done
        # Solution 2 fix (user change): latest_rtt defaults to +infinity, not -1,
        # so an unmeasured peer can never look like the fastest peer.
        # RTT samples and heartbeat loss counts are local-only (never on the wire).
        self.rtt_samples_ms: list[float] = []
        self.heartbeats_sent = 0
        self.heartbeats_acked = 0
        self.heartbeats_lost = 0

    def record_heartbeat_sent(self) -> None:
        """Count one PEER_HEARTBEAT probe sent to this peer."""
        self.heartbeats_sent += 1

    def record_rtt(self, rtt_seconds: float) -> None:
        """Store a measured RTT sample (seconds internally, ms for metrics)."""
        self.latest_rtt = rtt_seconds
        self.rtt_samples_ms.append(rtt_seconds * 1000.0)

    def record_heartbeat_ack(self, rtt_seconds: float) -> None:
        """A HEARTBEAT_ACK arrived: update both RTT and ACK counters."""
        self.heartbeats_acked += 1
        self.record_rtt(rtt_seconds)

    def record_heartbeat_lost(self) -> None:
        """A heartbeat timed out without HEARTBEAT_ACK."""
        self.heartbeats_lost += 1

    def mean_rtt_ms(self) -> float:
        """Mean measured RTT in milliseconds, or +inf if never measured."""
        if self.rtt_samples_ms:
            return sum(self.rtt_samples_ms) / len(self.rtt_samples_ms)
        if math.isfinite(self.latest_rtt):
            return self.latest_rtt * 1000.0
        return float("inf")

    def loss_rate(self) -> float:
        """Fraction of resolved heartbeats that were lost (0.0 when unknown)."""
        resolved = self.heartbeats_acked + self.heartbeats_lost
        if resolved == 0:
            return 0.0
        return self.heartbeats_lost / resolved

    def selection_score(self, loss_penalty_ms: float) -> float:
        """Lower is better: mean RTT + penalty * heartbeat loss rate."""
        return self.mean_rtt_ms() + loss_penalty_ms * self.loss_rate()

    # Solution 2 addition: convert local state into the wire-safe PeerRecord
    # used by PEER_LIST and PEER_UPDATE. latest_rtt stays local (not sent).
    def to_record(self) -> protocol.PeerRecord:
        """Convert this local peer object into its wire-safe PeerRecord form."""
        return protocol.PeerRecord(
            peer_id=self.id,
            ip=self.address[0],
            port=self.address[1],
            bitmap=self.latest_bitmap,
            done=bool(self.done),
        )

    # Solution 2 addition: rebuild a local peer_details object from a decoded
    # PeerRecord; called by the client after decode_packet() returns a typed body.
    @classmethod
    def from_record(cls, record: protocol.PeerRecord) -> "peer_details":
        """Build a local peer object from a decoded PeerRecord."""
        return cls(
            record.ip,
            record.port,
            latest_bitmap=record.bitmap,
            id=record.peer_id,
            done=record.done,
        )
