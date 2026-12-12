import json
from router import Router
from packet import Packet


class DVrouter(Router):
    """Distance Vector routing protocol with Poison Reverse."""

    MAX_METRIC = 16

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)
        self.heartbeat_time = heartbeat_time
        self.last_heartbeat = 0

        # port -> {"peer": str, "cost": int}
        self.interfaces = {}
        # peer_addr -> {dest_addr: metric}
        self.neighbor_tables = {}
        # dest_addr -> (total_cost, egress_port, next_peer)
        self.routing_table = {self.addr: (0, None, None)}

    def handle_packet(self, port, packet):
        if packet.is_traceroute:
            entry = self.routing_table.get(packet.dst_addr)
            if entry is not None:
                _, egress_port, _ = entry
                if egress_port is not None and egress_port != port:
                    self.send(egress_port, packet)
            return

        if port not in self.interfaces:
            return

        try:
            data = json.loads(packet.content)
            vector = data.get("vector")
            if not isinstance(vector, dict):
                return
        except (TypeError, ValueError, AttributeError):
            return

        peer_addr = self.interfaces[port]["peer"]
        self.neighbor_tables[peer_addr] = {
            dst: int(metric) for dst, metric in vector.items()
        }

        if self._rebuild_table():
            self._advertise_all()

    def handle_new_link(self, port, endpoint, cost):
        previous_peer = None
        if port in self.interfaces:
            previous_peer = self.interfaces[port]["peer"]

        self.interfaces[port] = {"peer": endpoint, "cost": cost}

        if previous_peer is not None and previous_peer != endpoint:
            self._drop_disconnected_peer(previous_peer)

        if self._rebuild_table():
            self._advertise_all()

    def handle_remove_link(self, port):
        info = self.interfaces.pop(port, None)
        if info is None:
            return

        self._drop_disconnected_peer(info["peer"])

        if self._rebuild_table():
            self._advertise_all()

    def handle_time(self, time_ms):
        if time_ms - self.last_heartbeat >= self.heartbeat_time:
            self.last_heartbeat = time_ms
            self._advertise_all()

    def _drop_disconnected_peer(self, peer_addr):
        active_peers = {iface["peer"] for iface in self.interfaces.values()}
        if peer_addr not in active_peers:
            self.neighbor_tables.pop(peer_addr, None)

    def _rebuild_table(self):
        snapshot = {
            dst: (val[0], val[1]) for dst, val in self.routing_table.items()
        }

        nodes = {self.addr}
        for iface in self.interfaces.values():
            nodes.add(iface["peer"])
        for tbl in self.neighbor_tables.values():
            nodes.update(tbl.keys())

        next_table = {self.addr: (0, None, None)}

        for target in nodes:
            if target == self.addr:
                continue

            chosen_cost = self.MAX_METRIC
            chosen_port = None
            chosen_peer = None

            for port, iface in self.interfaces.items():
                peer = iface["peer"]
                link_cost = iface["cost"]

                # Trường hợp đích là láng giềng trực tiếp qua cổng này
                if peer == target and link_cost < chosen_cost:
                    chosen_cost = link_cost
                    chosen_port = port
                    chosen_peer = peer

                # Trường hợp đi gián tiếp qua vector của láng giềng
                peer_vec = self.neighbor_tables.get(peer)
                if peer_vec is not None and target in peer_vec:
                    total = link_cost + peer_vec[target]
                    if total < chosen_cost:
                        chosen_cost = total
                        chosen_port = port
                        chosen_peer = peer

            if chosen_cost < self.MAX_METRIC and chosen_port is not None:
                next_table[target] = (chosen_cost, chosen_port, chosen_peer)

        self.routing_table = next_table
        updated_snapshot = {
            dst: (val[0], val[1]) for dst, val in self.routing_table.items()
        }
        return snapshot != updated_snapshot

    def _advertise_all(self):
        for port, iface in self.interfaces.items():
            peer = iface["peer"]
            outgoing_vec = {}

            for dst, (cost, _, next_hop) in self.routing_table.items():
                # Poison Reverse: ẩn tuyến đường nếu nút kế tiếp chính là peer nhận tin
                if next_hop == peer and dst != peer:
                    outgoing_vec[dst] = self.MAX_METRIC
                else:
                    outgoing_vec[dst] = cost

            body = json.dumps({"vector": outgoing_vec})
            pkt = Packet(Packet.ROUTING, self.addr, peer, body)
            self.send(port, pkt)

    def debug_string(self):
        rows = [f"[DV] Router {self.addr}"]
        for dst in sorted(self.routing_table):
            cost, port, peer = self.routing_table[dst]
            rows.append(f"  {dst}: cost={cost}, port={port}, next={peer}")
        return "\n".join(rows)