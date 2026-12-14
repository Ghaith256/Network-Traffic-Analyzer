# config.py

# Network interface used by Scapy to capture packets.
SCAPY_INTERFACE = "VirtualBox Host-Only Ethernet Adapter"

# Capture all packets.
# We can add a BPF filter later if needed.
BPF_FILTER = None

# Maximum number of recent packets kept in memory.
RECENT_PACKETS_LIMIT = 1000

# Number of seconds before each capture iteration ends.
SNIFF_TIMEOUT = 1

# Maximum time to wait for the sniffer thread to stop.
SNIFFER_JOIN_TIMEOUT = 3

# A flow is dropped after this many seconds without packets.
FLOW_IDLE_TIMEOUT = 60

# Maximum number of flows kept in memory.
MAX_FLOWS = 10000

PORT_SCAN_THRESHOLD = 20
PORT_SCAN_WINDOW_SECONDS = 5.0
PORT_SCAN_COOLDOWN_SECONDS = 60.0
MAX_ALERTS = 1000

# Per-machine overrides (not committed to Git).
try:
    from config_local import *
except ImportError:
    pass