
# config.py

# Network interface used by Scapy to capture packets.
SCAPY_INTERFACE = (
    r"\Device\NPF_{BBF0F89A-8A3F-4528-AFDC-A1233A60561D}"
)

# Capture all packets.
# We can add a BPF filter later if needed.
BPF_FILTER = None

# Maximum number of recent packets kept in memory.
RECENT_PACKETS_LIMIT = 1000

# Number of seconds before each capture iteration ends.
SNIFF_TIMEOUT = 1

# Maximum time to wait for the sniffer thread to stop.
SNIFFER_JOIN_TIMEOUT = 3