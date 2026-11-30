# Install Guide

## Requirements

- Linux
- Python 3.11+
- Tkinter
- `pkexec` or `sudo` for privileged firewall/hardening actions
- Optional: `notify-send` for desktop notifications
- Optional: `ufw` for firewall control

### Debian / Ubuntu / Parrot

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip python3-tk policykit-1 libnotify-bin ufw
```

Package names may vary slightly by distribution.

## Install the full suite locally

From the umbrella repository, with all tool repositories/directories available as siblings:

```bash
./scripts/install-suite.sh
source .venv/bin/activate
parrot-gui
```

The script creates a shared virtual environment and installs each tool in editable mode.

## Install one tool only

Example:

```bash
cd parrot-security-gui
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
parrot-gui
```

The GUI expects sibling tool directories by default. You can override the location:

```bash
export PARROT_PROJECTS_ROOT=/path/to/Projects
```

## Run checks

```bash
./scripts/check-suite.sh
```

## Desktop launcher

The GUI repository includes a `.desktop` file. Copy it to:

```bash
mkdir -p ~/.local/share/applications
cp ../parrot-security-gui/parrot-security-gui.desktop ~/.local/share/applications/
```

Adjust `Exec` and `Icon` paths if needed.

## Uninstall

Remove the virtual environment and installed editable packages, or delete the tool directories. GUI data is stored in:

```text
~/.local/share/parrot-security-gui/
```

Remove that directory only if you want to delete history/settings.
