import tempfile
import unittest
from pathlib import Path

from parrot_network.proc import (
    compute_rates,
    detect_alerts,
    map_processes,
    read_connections,
    read_interfaces,
)


class ProcTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "net").mkdir(parents=True)

    def tearDown(self):
        self.temporary.cleanup()

    def write(self, relative, content):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def make_fixtures(self):
        self.write(
            "net/dev",
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            "    lo: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n"
            "  eth0: 5000 50 1 2 0 0 0 0 7000 70 3 4 0 0 0 0\n",
        )
        self.write(
            "net/tcp",
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001\n"
            "   1: 0100007F:9C40 0100007F:0050 01 00000000:00000000 00:00000000 00000000  1000        0 1002\n",
        )
        self.write(
            "net/tcp6",
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 00000000000000000000000000000000:0947 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1003\n",
        )
        self.write(
            "net/udp",
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1004\n",
        )
        self.write("net/udp6", "")

    def test_interface_parsing_and_rates(self):
        self.make_fixtures()
        previous = read_interfaces(self.root)
        self.assertEqual(previous["eth0"].rx_bytes, 5000)
        self.assertEqual(previous["eth0"].tx_dropped, 4)
        current = read_interfaces(self.root)
        current["eth0"].rx_bytes += 1000
        current["eth0"].tx_bytes += 2000
        rates = compute_rates(previous, current, 2.0)
        self.assertEqual(rates["eth0"]["rx_bps"], 500)
        self.assertEqual(rates["eth0"]["tx_bps"], 1000)

    def test_connection_parsing_and_addresses(self):
        self.make_fixtures()
        connections = read_connections(self.root)
        self.assertEqual(len(connections), 4)
        listener = next(item for item in connections if item.local_port == 6379)
        self.assertEqual(listener.local_address, "0.0.0.0")
        self.assertTrue(listener.wildcard_listener)
        established = next(item for item in connections if item.state == "ESTABLISHED")
        self.assertEqual(established.remote_port, 80)
        ipv6 = next(item for item in connections if item.protocol == "tcp6")
        self.assertEqual(ipv6.local_address, "::")
        self.assertEqual(ipv6.local_port, 2375)

    def test_process_mapping(self):
        self.make_fixtures()
        connections = read_connections(self.root)
        process_dir = self.root / "123"
        (process_dir / "fd").mkdir(parents=True)
        (process_dir / "comm").write_text("redis-server\n", encoding="utf-8")
        (process_dir / "fd" / "3").symlink_to("socket:[1001]")
        map_processes(self.root, connections)
        listener = next(item for item in connections if item.inode == 1001)
        self.assertEqual(listener.pid, 123)
        self.assertEqual(listener.process, "redis-server")

    def test_alerts_detect_risky_listeners_and_plaintext(self):
        self.make_fixtures()
        connections = read_connections(self.root)
        rates = {"eth0": {"rx_bps": 20_000_000, "tx_bps": 0, "rx_pps": 0, "tx_pps": 0, "rx_errors_delta": 1, "tx_errors_delta": 0, "rx_dropped_delta": 1, "tx_dropped_delta": 0}}
        alerts = detect_alerts(rates, connections, threshold_mbps=100)
        ids = {alert["id"] for alert in alerts}
        self.assertIn("NET-001", ids)
        self.assertIn("NET-002", ids)
        self.assertIn("NET-003", ids)
        self.assertIn("NET-004", ids)
        self.assertIn("NET-006", ids)

    def test_new_listener_alert(self):
        self.make_fixtures()
        connections = read_connections(self.root)
        alerts = detect_alerts({}, connections, previous_listeners=set())
        self.assertTrue(any(alert["id"] == "NET-005" for alert in alerts))


if __name__ == "__main__":
    unittest.main()
