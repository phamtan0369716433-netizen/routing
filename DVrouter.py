import json
from collections import namedtuple

from router import Router
from packet import Packet

INFINITY = 64

Route = namedtuple("Route", ["cost", "port", "via"])
Link = namedtuple("Link", ["peer", "cost"])


class DVrouter(Router):
    """Distance Vector với Poison Reverse."""

    def __init__(self, addr, heartbeat_time):
        super().__init__(addr)
        self.heartbeat_time = heartbeat_time
        self.last_heartbeat = 0

        self.links = {}          # port -> Link
        self.peer_vectors = {}   # peer -> {dest: metric}
        self.table = {addr: Route(0, None, None)}

    # ------------------------------------------------------------------
    # Các sự kiện từ mô phỏng
    # ------------------------------------------------------------------
    def handle_packet(self, port, packet):
        if packet.is_traceroute:
            self._forward_data(packet)
            return

        link = self.links.get(port)
        if link is None:
            return

        vector = self._parse_vector(packet.content)
        if vector is None:
            return

        self.peer_vectors[link.peer] = vector
        if self._recompute():
            self._broadcast()

    def handle_new_link(self, port, endpoint, cost):
        old = self.links.get(port)
        self.links[port] = Link(endpoint, cost)

        if old is not None and old.peer != endpoint:
            self._forget_if_orphan(old.peer)

        self._recompute()
        self._broadcast()

    def handle_remove_link(self, port):
        removed = self.links.pop(port, None)
        if removed is None:
            return

        self._forget_if_orphan(removed.peer)
        if self._recompute():
            self._broadcast()

    def handle_time(self, time_ms):
        if time_ms - self.last_heartbeat < self.heartbeat_time:
            return
        self.last_heartbeat = time_ms
        self._broadcast()

    # ------------------------------------------------------------------
    # Hàm phụ
    # ------------------------------------------------------------------
    def _forward_data(self, packet):
        route = self.table.get(packet.dst_addr)
        if route is not None and route.port is not None:
            self.send(route.port, packet)

    @staticmethod
    def _parse_vector(content):
        try:
            raw = json.loads(content).get("vector")
            if not isinstance(raw, dict):
                return None
            return {dest: int(metric) for dest, metric in raw.items()}
        except (TypeError, ValueError, AttributeError):
            return None

    def _forget_if_orphan(self, peer):
        still_linked = any(l.peer == peer for l in self.links.values())
        if not still_linked:
            self.peer_vectors.pop(peer, None)

    def _known_destinations(self):
        dests = {self.addr}
        dests.update(l.peer for l in self.links.values())
        for vec in self.peer_vectors.values():
            dests.update(vec)
        dests.discard(self.addr)
        return dests

    def _best_route(self, dest):
        best = None
        best_cost = INFINITY

        for port, link in self.links.items():
            if link.peer == dest and link.cost < best_cost:
                best_cost = link.cost
                best = Route(link.cost, port, link.peer)

            vec = self.peer_vectors.get(link.peer)
            if vec is not None and dest in vec:
                via_cost = link.cost + vec[dest]
                if via_cost < best_cost:
                    best_cost = via_cost
                    best = Route(via_cost, port, link.peer)

        return best

    def _recompute(self):
        """Tính lại bảng định tuyến; trả về True nếu có thay đổi."""
        before = {d: (r.cost, r.port) for d, r in self.table.items()}

        fresh = {self.addr: Route(0, None, None)}
        for dest in self._known_destinations():
            route = self._best_route(dest)
            if route is not None:
                fresh[dest] = route
        self.table = fresh

        after = {d: (r.cost, r.port) for d, r in self.table.items()}
        return before != after

    def _vector_for(self, peer):
        vec = {}
        for dest, route in self.table.items():
            poisoned = route.via == peer and dest != peer
            vec[dest] = INFINITY if poisoned else route.cost
        return vec

    def _broadcast(self):
        for port, link in self.links.items():
            payload = json.dumps({"vector": self._vector_for(link.peer)})
            self.send(port, Packet(Packet.ROUTING, self.addr, link.peer, payload))

    def debug_string(self):
        lines = [f"[DV] Router {self.addr}"]
        for dest in sorted(self.table):
            r = self.table[dest]
            lines.append(f"  {dest}: cost={r.cost}, port={r.port}, next={r.via}")
        return "\n".join(lines)