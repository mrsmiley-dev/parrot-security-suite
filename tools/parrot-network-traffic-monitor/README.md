# Parrot Network Traffic Monitor

A read-only local network traffic and connection monitor for Linux with a modern interactive CLI dashboard.

- Live interface RX/TX rates, packet rates, errors, and drops
- TCP/UDP connection and listener snapshots
- Optional process ownership mapping through `/proc`
- Alerts for risky wildcard listeners, new listeners, plaintext connections, errors, drops, and high throughput
- Text and JSON output for scripting

> This tool does not capture packet payloads, enable promiscuous mode, inject traffic, or scan remote hosts. Some process/firewall details may require elevated privileges.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## Interactive UI

```bash
parrot-network
```

The dashboard provides a persistent PARROT banner/version, arrow-key navigation, a live traffic view, connection/interface snapshots, and health alerts. Press `q` to stop live monitoring.

## CLI examples

```bash
parrot-network snapshot --format json --output network.json
parrot-network monitor --interval 1 --duration 30
parrot-network monitor --interval 2 --format json
parrot-network connections --listening
parrot-network connections --state ESTABLISHED --format json
parrot-network interfaces
```

Use `--no-process` to skip process mapping, or `--proc-root` to inspect an alternate proc filesystem.

## Development

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT.
