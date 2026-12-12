import heapq
import json
from collections import namedtuple

from router import Router
from packet import Packet

Adjacency = namedtuple("Adjacency", ["neighbor", "cost"])


class LSrouter(Router):
    """Link State: flooding có kiểm soát + Dijkstra."""

    def __init__(self, addr, heartbeat_time):
        super().__init__(addr)
        self.heartbeat_time = heartbeat_time
        self.last_heartbeat = 0

        self.my_seq = 0
        self.adjacent = {}                       # port -> Adjacency
        self.lsdb = {addr: (0, {})}              # router -> (seq, {nbr: cost})
        self.forwarding = {}                     # dest -> port

    # ------------------------------------------------------------------
    # Các sự kiện từ mô phỏng
    # ------------------------------------------------------------------
    def handle_packet(self, port, packet):
        if packet.is_traceroute:
            out = self.forwarding.get(packet.dst_addr)
            if out is not None:
                self.send(out, packet)
            return

        if port not in self.adjacent:
            return

        parsed = self._decode_lsa(packet.content)
        if parsed is None:
            return

        origin, seq, costs = parsed
        if origin == self.addr:
            return

        known = self.lsdb.get(origin)
        if known is not None and seq <= known[0]:
            return

        self.lsdb[origin] = (seq, costs)
        self._compute_paths()
        self._flood(packet, skip_port=port)

    def handle_new_link(self, port, endpoint, cost):
        self.adjacent[port] = Adjacency(endpoint, cost)
        self._announce_change()

    def handle_remove_link(self, port):
        if self.adjacent.pop(port, None) is not None:
            self._announce_change()

    def handle_time(self, time_ms):
        if time_ms - self.last_heartbeat < self.heartbeat_time:
            return
        self.last_heartbeat = time_ms
        self._send_self_lsa()

    # ------------------------------------------------------------------
    # LSA
    # ------------------------------------------------------------------
    @staticmethod
    def _decode_lsa(content):
        try:
            msg = json.loads(content)
            origin = msg["origin"]
            seq = int(msg["seq"])
            costs = {n: int(c) for n, c in msg["adj"].items()}
            return origin, seq, costs
        except (TypeError, ValueError, KeyError, AttributeError):
            return None

    def _cheapest_neighbors(self):
        """neighbor -> (cost, port) với link rẻ nhất."""
        best = {}
        for port, adj in self.adjacent.items():
            cur = best.get(adj.neighbor)
            if cur is None or adj.cost < cur[0]:
                best[adj.neighbor] = (adj.cost, port)
        return best

    def _announce_change(self):
        self.my_seq += 1
        costs = {n: c for n, (c, _) in self._cheapest_neighbors().items()}
        self.lsdb[self.addr] = (self.my_seq, costs)
        self._compute_paths()
        self._send_self_lsa()

    def _send_self_lsa(self):
        seq, costs = self.lsdb[self.addr]
        body = json.dumps({"origin": self.addr, "seq": seq, "adj": costs})
        for port, adj in self.adjacent.items():
            self.send(port, Packet(Packet.ROUTING, self.addr, adj.neighbor, body))

    def _flood(self, packet, skip_port):
        for port, adj in self.adjacent.items():
            if port == skip_port:
                continue
            copy = Packet(Packet.ROUTING, packet.src_addr, adj.neighbor, packet.content)
            self.send(port, copy)

    # ------------------------------------------------------------------
    # Dijkstra
    # ------------------------------------------------------------------
    def _edge_usable(self, u, v):
        """Chỉ dùng cạnh u->v nếu v (nếu đã biết) cũng khai báo u."""
        entry = self.lsdb.get(v)
        return entry is None or u in entry[1]

    def _compute_paths(self):
        direct = self._cheapest_neighbors()

        dist = {self.addr: 0}
        first_hop = {}
        frontier = []

        for nbr, (cost, _) in direct.items():
            dist[nbr] = cost
            first_hop[nbr] = nbr
            heapq.heappush(frontier, (cost, nbr))

        while frontier:
            d, u = heapq.heappop(frontier)
            if d > dist.get(u, float("inf")):
                continue

            entry = self.lsdb.get(u)
            if entry is None:
                continue

            for v, w in entry[1].items():
                if v == self.addr or not self._edge_usable(u, v):
                    continue
                nd = d + w
                if nd < dist.get(v, float("inf")):
                    dist[v] = nd
                    first_hop[v] = first_hop[u]
                    heapq.heappush(frontier, (nd, v))

        self.forwarding = {
            dest: direct[hop][1]
            for dest, hop in first_hop.items()
            if hop in direct
        }

    def debug_string(self):
        lines = [f"[LS] Router {self.addr} (seq={self.my_seq})"]
        for dest in sorted(self.forwarding):
            lines.append(f"  {dest} -> port {self.forwarding[dest]}")
        return "\n".join(lines)