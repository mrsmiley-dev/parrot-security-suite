"""Read-only Linux /proc network parsers."""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

RISKY_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "HIGH"),
    23: ("Telnet", "HIGH"),
    69: ("TFTP", "HIGH"),
    111: ("RPCbind", "MEDIUM"),
    135: ("MS-RPC", "MEDIUM"),
    139: ("NetBIOS", "MEDIUM"),
    445: ("SMB", "HIGH"),
    1433: ("MSSQL", "MEDIUM"),
    1521: ("Oracle DB", "MEDIUM"),
    2049: ("NFS", "MEDIUM"),
    2375: ("Docker API", "CRITICAL"),
    3306: ("MySQL", "MEDIUM"),
    3389: ("RDP", "MEDIUM"),
    5432: ("PostgreSQL", "MEDIUM"),
    5900: ("VNC", "MEDIUM"),
    6379: ("Redis", "HIGH"),
    9200: ("Elasticsearch", "HIGH"),
    11211: ("Memcached", "HIGH"),
    27017: ("MongoDB", "HIGH"),
}

PLAINTEXT_PORTS = {21, 23, 80, 110, 143, 8080}


@dataclass(slots=True)
class InterfaceStats:
    name: str
    rx_bytes: int
    tx_bytes: int
    rx_packets: int
    tx_packets: int
    rx_errors: int
    tx_errors: int
    rx_dropped: int
    tx_dropped: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "rx_packets": self.rx_packets,
            "tx_packets": self.tx_packets,
            "rx_errors": self.rx_errors,
            "tx_errors": self.tx_errors,
            "rx_dropped": self.rx_dropped,
            "tx_dropped": self.tx_dropped,
        }


@dataclass(slots=True)
class Connection:
    protocol: str
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    state: str
    inode: int
    pid: int | None = None
    process: str = ""

    @property
    def is_listener(self) -> bool:
        return self.state == "LISTEN" or (self.protocol.startswith("udp") and self.remote_port == 0)

    @property
    def wildcard_listener(self) -> bool:
        return self.is_listener and self.local_address in {"0.0.0.0", "::"}

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "local_address": self.local_address,
            "local_port": self.local_port,
            "remote_address": self.remote_address,
            "remote_port": self.remote_port,
            "state": self.state,
            "inode": self.inode,
            "pid": self.pid,
            "process": self.process,
            "listener": self.is_listener,
            "wildcard_listener": self.wildcard_listener,
        }


def _decode_ipv4(hex_address: str) -> str:
    try:
        return socket.inet_ntop(socket.AF_INET, bytes.fromhex(hex_address)[::-1])
    except (ValueError, OSError):
        return hex_address


def _decode_ipv6(hex_address: str) -> str:
    try:
        raw = b"".join(bytes.fromhex(hex_address[index : index + 8])[::-1] for index in range(0, 32, 8))
        return socket.inet_ntop(socket.AF_INET6, raw)
    except (ValueError, OSError):
        return hex_address


def read_interfaces(proc_root: str | Path = "/proc") -> dict[str, InterfaceStats]:
    path = Path(proc_root) / "net/dev"
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise RuntimeError(f"Could not read {path}: {exc}") from exc
    interfaces: dict[str, InterfaceStats] = {}
    for line in content.splitlines()[2:]:
        if ":" not in line:
            continue
        name, values = line.split(":", 1)
        fields = values.split()
        if len(fields) < 16:
            continue
        numbers = [int(value) for value in fields[:16]]
        interfaces[name.strip()] = InterfaceStats(
            name=name.strip(),
            rx_bytes=numbers[0],
            rx_packets=numbers[1],
            rx_errors=numbers[2],
            rx_dropped=numbers[3],
            tx_bytes=numbers[8],
            tx_packets=numbers[9],
            tx_errors=numbers[10],
            tx_dropped=numbers[11],
        )
    return interfaces


def compute_rates(
    previous: dict[str, InterfaceStats],
    current: dict[str, InterfaceStats],
    elapsed: float,
) -> dict[str, dict[str, float]]:
    if elapsed <= 0:
        elapsed = 1.0
    rates: dict[str, dict[str, float]] = {}
    for name, stats in current.items():
        old = previous.get(name)
        if old is None:
            rates[name] = {"rx_bps": 0.0, "tx_bps": 0.0, "rx_pps": 0.0, "tx_pps": 0.0, "rx_errors_delta": 0, "tx_errors_delta": 0, "rx_dropped_delta": 0, "tx_dropped_delta": 0}
            continue
        rates[name] = {
            "rx_bps": max(0, stats.rx_bytes - old.rx_bytes) / elapsed,
            "tx_bps": max(0, stats.tx_bytes - old.tx_bytes) / elapsed,
            "rx_pps": max(0, stats.rx_packets - old.rx_packets) / elapsed,
            "tx_pps": max(0, stats.tx_packets - old.tx_packets) / elapsed,
            "rx_errors_delta": max(0, stats.rx_errors - old.rx_errors),
            "tx_errors_delta": max(0, stats.tx_errors - old.tx_errors),
            "rx_dropped_delta": max(0, stats.rx_dropped - old.rx_dropped),
            "tx_dropped_delta": max(0, stats.tx_dropped - old.tx_dropped),
        }
    return rates


def _read_socket_table(path: Path, protocol: str) -> list[Connection]:
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    connections: list[Connection] = []
    ipv6 = protocol.endswith("6")
    for line in content.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        local_address, _, local_port = fields[1].partition(":")
        remote_address, _, remote_port = fields[2].partition(":")
        state_code = fields[3].upper()
        if protocol.startswith("tcp"):
            state = TCP_STATES.get(state_code, state_code)
        else:
            state = "ESTABLISHED" if state_code == "01" else "UNCONNECTED"
        try:
            inode = int(fields[9])
            local_port_number = int(local_port, 16)
            remote_port_number = int(remote_port, 16)
        except ValueError:
            continue
        connections.append(
            Connection(
                protocol=protocol,
                local_address=_decode_ipv6(local_address) if ipv6 else _decode_ipv4(local_address),
                local_port=local_port_number,
                remote_address=_decode_ipv6(remote_address) if ipv6 else _decode_ipv4(remote_address),
                remote_port=remote_port_number,
                state=state,
                inode=inode,
            )
        )
    return connections


def read_connections(proc_root: str | Path = "/proc") -> list[Connection]:
    root = Path(proc_root)
    connections: list[Connection] = []
    for protocol in ("tcp", "tcp6", "udp", "udp6"):
        connections.extend(_read_socket_table(root / "net" / protocol, protocol))
    return connections


def map_processes(proc_root: str | Path, connections: list[Connection], *, max_pids: int = 1000) -> None:
    root = Path(proc_root)
    wanted = {connection.inode for connection in connections if connection.inode}
    if not wanted:
        return
    owners: dict[int, tuple[int, str]] = {}
    try:
        entries = sorted(root.iterdir(), key=lambda item: item.name)
    except OSError:
        return
    scanned = 0
    for entry in entries:
        if not entry.name.isdigit():
            continue
        scanned += 1
        if scanned > max_pids:
            break
        fd_directory = entry / "fd"
        try:
            descriptors = list(fd_directory.iterdir())
        except OSError:
            continue
        pid = int(entry.name)
        process_name = ""
        for descriptor in descriptors:
            try:
                target = os.readlink(descriptor)
            except OSError:
                continue
            if not target.startswith("socket:["):
                continue
            try:
                inode = int(target[8:-1])
            except ValueError:
                continue
            if inode in wanted and inode not in owners:
                if not process_name:
                    try:
                        process_name = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
                    except OSError:
                        process_name = ""
                owners[inode] = (pid, process_name)
        if len(owners) == len(wanted):
            break
    for connection in connections:
        owner = owners.get(connection.inode)
        if owner:
            connection.pid, connection.process = owner


def detect_alerts(
    rates: dict[str, dict[str, float]],
    connections: list[Connection],
    *,
    threshold_mbps: float = 100.0,
    previous_listeners: set[tuple[str, int]] | None = None,
) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    threshold_bps = threshold_mbps * 1_000_000 / 8
    for name, rate in rates.items():
        if name == "lo":
            continue
        if rate["rx_bps"] >= threshold_bps or rate["tx_bps"] >= threshold_bps:
            alerts.append({"id": "NET-001", "severity": "MEDIUM", "title": f"High throughput on {name}", "detail": f"RX {rate['rx_bps'] * 8 / 1_000_000:.1f} Mbps, TX {rate['tx_bps'] * 8 / 1_000_000:.1f} Mbps"})
        if rate["rx_errors_delta"] or rate["tx_errors_delta"]:
            alerts.append({"id": "NET-002", "severity": "MEDIUM", "title": f"Interface errors on {name}", "detail": f"RX errors +{rate['rx_errors_delta']}, TX errors +{rate['tx_errors_delta']}"})
        if rate["rx_dropped_delta"] or rate["tx_dropped_delta"]:
            alerts.append({"id": "NET-003", "severity": "LOW", "title": f"Packet drops on {name}", "detail": f"RX drops +{rate['rx_dropped_delta']}, TX drops +{rate['tx_dropped_delta']}"})

    current_listeners: set[tuple[str, int]] = set()
    for connection in connections:
        if connection.is_listener:
            current_listeners.add((connection.protocol, connection.local_port))
            if connection.wildcard_listener and connection.local_port in RISKY_PORTS:
                service, severity = RISKY_PORTS[connection.local_port]
                alerts.append({"id": "NET-004", "severity": severity, "title": f"{service} listening on all interfaces", "detail": f"{connection.protocol} port {connection.local_port}"})
            if previous_listeners is not None and (connection.protocol, connection.local_port) not in previous_listeners:
                alerts.append({"id": "NET-005", "severity": "LOW", "title": "New listening port detected", "detail": f"{connection.protocol} port {connection.local_port}"})
        elif connection.state == "ESTABLISHED" and connection.remote_port in PLAINTEXT_PORTS:
            alerts.append({"id": "NET-006", "severity": "LOW", "title": "Plaintext protocol connection", "detail": f"{connection.remote_address}:{connection.remote_port}"})
    return alerts
