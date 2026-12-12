import heapq
import json
from router import Router
from packet import Packet


class LSrouter(Router):
    """Link State routing protocol using controlled flooding and Dijkstra."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)
        self.heartbeat_time = heartbeat_time
        self.last_heartbeat = 0

        self.sequence = 0
        # port -> (neighbor_addr, link_cost)
        self.ports = {}
        # router_addr -> {"seq": int, "adj": {neighbor_addr: cost}}
        self.topology = {self.addr: {"seq": 0, "adj": {}}}
        # dst_addr -> egress_port
        self.fib = {}

    def handle_packet(self, port, packet):
        if packet.is_traceroute:
            egress = self.fib.get(packet.dst_addr)
            if egress is not None and egress != port:
                self.send(egress, packet)
            return

        if port not in self.ports:
            return

        try:
            msg = json.loads(packet.content)
            origin = msg["origin"]
            seq = int(msg["seq"])
            adj = {k: int(v) for k, v in msg["adj"].items()}
        except (TypeError, ValueError, KeyError, AttributeError):
            return

        if origin == self.addr:
            return

        existing = self.topology.get(origin)
        if existing is not None and seq <= existing["seq"]:
            return

        self.topology[origin] = {"seq": seq, "adj": adj}
        self._run_dijkstra()
        self._relay_lsa(packet, ingress_port=port)

    def handle_new_link(self, port, endpoint, cost):
        self.ports[port] = (endpoint, cost)
        self._refresh_own_lsa()

    def handle_remove_link(self, port):
        if port in self.ports:
            del self.ports[port]
            self._refresh_own_lsa()

    def handle_time(self, time_ms):
        if time_ms - self.last_heartbeat >= self.heartbeat_time:
            self.last_heartbeat = time_ms
            self._send_own_lsa()

    def _refresh_own_lsa(self):
        self.sequence += 1
        neighbors = {}
        for _, (nbr, cost) in self.ports.items():
            if nbr not in neighbors or cost < neighbors[nbr]:
                neighbors[nbr] = cost

        self.topology[self.addr] = {"seq": self.sequence, "adj": neighbors}
        self._run_dijkstra()
        self._send_own_lsa()

    def _send_own_lsa(self):
        record = self.topology[self.addr]
        payload = json.dumps({
            "origin": self.addr,
            "seq": record["seq"],
            "adj": record["adj"],
        })
        for port, (nbr_addr, _) in self.ports.items():
            pkt = Packet(Packet.ROUTING, self.addr, nbr_addr, payload)
            self.send(port, pkt)

    def _relay_lsa(self, packet, ingress_port):
        for port, (nbr_addr, _) in self.ports.items():
            if port == ingress_port:
                continue
            clone = Packet(
                Packet.ROUTING,
                packet.src_addr,
                nbr_addr,
                packet.content,
            )
            self.send(port, clone)

    def _run_dijkstra(self):
        direct_port = {}
        direct_cost = {}
        for port, (nbr, cost) in self.ports.items():
            if nbr not in direct_cost or cost < direct_cost[nbr]:
                direct_cost[nbr] = cost
                direct_port[nbr] = port

        shortest = {self.addr: 0}
        initial_hop = {}
        heap = []

        for nbr, cost in direct_cost.items():
            shortest[nbr] = cost
            initial_hop[nbr] = nbr
            heapq.heappush(heap, (cost, nbr))

        while heap:
            cost_u, u = heapq.heappop(heap)
            if cost_u > shortest.get(u, float("inf")):
                continue

            node_data = self.topology.get(u)
            if node_data is None:
                continue

            for v, weight in node_data["adj"].items():
                if v == self.addr:
                    continue
                # Bỏ qua cạnh nếu đầu kia đã cập nhật trạng thái ngắt kết nối
                if v in self.topology and u not in self.topology[v]["adj"]:
                    continue

                candidate = cost_u + weight
                if candidate < shortest.get(v, float("inf")):
                    shortest[v] = candidate
                    initial_hop[v] = initial_hop[u]
                    heapq.heappush(heap, (candidate, v))

        new_fib = {}
        for dst, hop in initial_hop.items():
            if hop in direct_port:
                new_fib[dst] = direct_port[hop]
        self.fib = new_fib

    def debug_string(self):
        rows = [f"[LS] Router {self.addr} (seq={self.sequence})"]
        for dst in sorted(self.fib):
            rows.append(f"  {dst} -> port {self.fib[dst]}")
        return "\n".join(rows)