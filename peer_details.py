import protocol


# Local peer state kept by client/server. Solution 2 sends this state through
# protocol.PeerRecord instead of pickling the whole peer_details object.
class peer_details:
    def __init__(self, ip, port, latest_bitmap=0, latest_rtt=-1, id=-1, done=False):  #TODO: make it so done close all threads in client but listen thread
        self.id = id
        self.address = (ip, port)
        self.latest_bitmap = latest_bitmap
        self.latest_rtt = latest_rtt
        self.done = done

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
