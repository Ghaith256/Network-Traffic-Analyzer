# Network Traffic Analyzer — API Contract (Frozen v1.0)

- **Base URL:** `http://127.0.0.1:8000`
- **Owner:** M1 (Ghaith) | **Consumer:** M2 (Amer)
- **Status:** Frozen for Stage S4 Dashboard integration

---

## 1. `GET /api/stats`
Polled every 1 second by the dashboard to compute live packets-per-second (PPS) and update summary counters.

### Response Schema (`200 OK`)
| Key | Type | Description |
| :--- | :--- | :--- |
| `total_packets` | `int` | Cumulative count of captured packets since startup |
| `total_bytes` | `int` | Cumulative size in bytes of all captured packets |
| `tcp_packets` | `int` | Cumulative count of TCP packets |
| `non_tcp_packets` | `int` | Cumulative count of UDP, ICMP, and other non-TCP packets |
| `sniffer_running` | `bool` | `true` if background capture thread is active |

### Example Response
```json
{
  "total_packets": 142,
  "total_bytes": 18420,
  "tcp_packets": 110,
  "non_tcp_packets": 32,
  "sniffer_running": true
}
```

---

## 2. `GET /api/packets?limit=50`
Returns the most recent captured packets (`limit` allowed range: `1` to `500`, default `50`), ordered oldest-first within the returned slice.

### Response Schema (`200 OK`)
```json
{
  "count": 1,
  "packets": [ ... ]
}
```

| Packet Key | Type | Description |
| :--- | :--- | :--- |
| `timestamp` | `string` | ISO 8601 UTC timestamp |
| `ts` | `float` | Unix epoch timestamp in seconds |
| `packet_size` | `int` | Total packet frame length in bytes |
| `protocol` | `string` | `TCP`, `UDP`, `ICMP`, `ICMPv6`, `IP-<n>`, `IPv6-<n>`, or `OTHER` |
| `src_mac`, `dst_mac` | `string \| null` | Source and destination Ethernet MAC addresses |
| `src_ip`, `dst_ip` | `string \| null` | Source and destination IPv4 or IPv6 addresses |
| `src_port`, `dst_port` | `int \| null` | Source and destination TCP/UDP ports |
| `tcp_flags`, `tcp_options` | `string \| null` | TCP flags string (e.g. `"S"`, `"SA"`) and raw options repr |
| `tcp_seq`, `tcp_ack` | `int \| null` | TCP sequence and acknowledgment numbers |
| `tcp_data_offset`, `tcp_reserved` | `int \| null` | TCP header data offset and reserved bits |
| `tcp_window`, `tcp_checksum`, `tcp_urgent_pointer` | `int \| null` | TCP window size, checksum, and urgent pointer |

---

## 3. `GET /api/status`
Health check for the background Scapy capture thread.

### Response Schema (`200 OK`)
| Key | Type | Description |
| :--- | :--- | :--- |
| `sniffer_running` | `bool` | `true` if the sniffer thread is alive |
| `sniffer_error` | `string \| null` | Exception summary if the sniffer crashed, otherwise `null` |

---

## 4. `GET /api/flows?limit=50`
Active one-way flows (A→B and B→A are separate), most recently updated first. `limit`: `1` to `500`, default `50`. A flow is dropped after 60 s without packets; at most 10000 flows are kept. Packets without IP addresses (e.g. ARP) are not tracked.

### Response Schema (`200 OK`)
| Key | Type | Description |
| :--- | :--- | :--- |
| `count` | `int` | Number of flows in this response |
| `total_active` | `int` | Number of flows currently in the table |
| `flows` | `array` | Flow objects (below) |

| Flow Key | Type | Description |
| :--- | :--- | :--- |
| `src_ip`, `dst_ip` | `string` | Flow endpoints |
| `src_port`, `dst_port` | `int \| null` | `null` for protocols without ports |
| `protocol` | `string` | Same values as in `/api/packets` |
| `packet_count`, `byte_count` | `int` | Totals for this flow |
| `start_time`, `last_time` | `float` | Unix epoch seconds |
| `duration` | `float` | `last_time - start_time`, in seconds |
| `tcp_flags` | `string \| null` | All flags seen in this direction (e.g. `"SPA"`), `null` if not TCP |
