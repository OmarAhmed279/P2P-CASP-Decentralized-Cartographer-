import protocol


class peer_details:
    def __init__(self, ip, port, latest_bitmap=0, latest_rtt=-1, id=-1, done=False):  # TODO: make it so done closes all threads in client but listen thread
        self.id = id
        self.address = (ip, port)
        self.latest_bitmap = latest_bitmap
        self.latest_rtt = latest_rtt
        self.done = done

    def to_record(self) -> protocol.PeerRecord:
        """Convert this local peer object into its wire-safe PeerRecord form."""
        return protocol.PeerRecord(
            peer_id=self.id,
            ip=self.address[0],
            port=self.address[1],
            bitmap=self.latest_bitmap,
            done=bool(self.done),
        )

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
