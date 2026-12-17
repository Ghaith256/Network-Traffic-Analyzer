# Network Traffic Analyzer — API Contract (Frozen v1.1)

- **Base URL:** `http://127.0.0.1:8000`
- **Owner:** M1 (Ghaith) | **Consumer:** M2 (Amer)
- **Status:** Frozen v1.1. Endpoints 1 to 6 are unchanged from v1.0. v1.1 adds the read-only history endpoints (7 and 8) and SQLite persistence (Stage S8).

---

## 1. `GET /api/stats`
Polled every 1 second by the dashboard to compute live packets-per-second (PPS) and update summary counters. All counters start from `0` on every run of the application (they are not restored from the database).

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
Returns the most recent captured packets of the current run (`limit` allowed range: `1` to `500`, default `50`), ordered oldest-first within the returned slice. Older packets are available in `/api/history/packets`.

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
Active one-way flows (A→B and B→A are separate), most recently updated first. `limit`: `1` to `500`, default `50`. A flow is dropped after 60 s without packets; at most 10000 flows are kept. Packets without IP addresses (e.g. ARP) are not tracked. Flows that were dropped are saved in SQLite and available in `/api/history/flows`.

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

---

## 5. `GET /api/alerts?limit=50`
Detected anomalies, newest first. `limit`: `1` to `200`, default `50`. At most 200 alerts are served from memory. Alerts are also saved in SQLite (the newest 1000 are kept), and the latest 200 are reloaded into this endpoint when the application starts, so alerts survive a restart.

### Response Schema (`200 OK`)
| Key | Type | Description |
| :--- | :--- | :--- |
| `count` | `int` | Number of alerts in this response |
| `alerts` | `array` | Alert objects (below) |

| Alert Key | Type | Description |
| :--- | :--- | :--- |
| `type` | `string` | `port_scan`, `syn_flood`, or `traffic_spike` |
| `source` | `string` | Source IP of the attack, or `network` for a spike with no clear sender |
| `time` | `float` | Unix epoch seconds. Port scan and SYN flood use the packet time, traffic spike uses the detection time |
| `detail` | `string` | Human-readable description of what was detected |

### Example Response
```json
{
  "count": 1,
  "alerts": [
    {
      "type": "port_scan",
      "source": "192.168.56.101",
      "time": 1797509482.35,
      "detail": "20 distinct ports within 5 s"
    }
  ]
}
```

---

## 6. `GET /api/top-talkers?limit=10`
Sources ranked by total packets sent across the active flows (ties broken by bytes). `limit`: `1` to `100`, default `10`. Flows are one-way, so a source is counted by the packets it sends.

### Response Schema (`200 OK`)
| Key | Type | Description |
| :--- | :--- | :--- |
| `count` | `int` | Number of talkers in this response |
| `total_sources` | `int` | Number of distinct sources in the active flows |
| `talkers` | `array` | Talker objects (below) |

| Talker Key | Type | Description |
| :--- | :--- | :--- |
| `source` | `string` | Source IP address |
| `packet_count` | `int` | Packets sent in the active flows |
| `byte_count` | `int` | Bytes sent in the active flows |
| `flow_count` | `int` | Number of active flows from this source |

### Example Response
```json
{
  "count": 1,
  "total_sources": 3,
  "talkers": [
    {
      "source": "192.168.56.101",
      "packet_count": 1240,
      "byte_count": 74400,
      "flow_count": 1000
    }
  ]
}
```

---

## 7. `GET /api/history/packets?limit=100`
Packets saved in SQLite, newest first (new in v1.1). `limit`: `1` to `1000`, default `100`. Only the newest 100000 packets are kept. Packets are written in batches every 3 s, so the newest packets may appear a few seconds late. This is a rolling window of recent history, not a full archive. Row keys are the same as the packet keys in `/api/packets`.

### Response Schema (`200 OK`)
| Key | Type | Description |
| :--- | :--- | :--- |
| `count` | `int` | Number of packets in this response |
| `packets` | `array` | Packet objects (same keys as `/api/packets`), newest first |

---

## 8. `GET /api/history/flows?limit=100`
Flows saved in SQLite, newest first (new in v1.1). A flow is saved when it expires (60 s without packets) or is evicted because the table is full, and every flow still active is saved when the application shuts down. `limit`: `1` to `1000`, default `100`. Only the newest 20000 flows are kept. Flows are written in batches every 3 s. Row keys are the same as the flow keys in `/api/flows`.

### Response Schema (`200 OK`)
| Key | Type | Description |
| :--- | :--- | :--- |
| `count` | `int` | Number of flows in this response |
| `flows` | `array` | Flow objects (same keys as `/api/flows`), newest first |

---

## Changelog

| Version | Change |
| :--- | :--- |
| v1.0 | Endpoints 1 to 6 frozen for the S4 dashboard integration |
| v1.1 | Added `/api/history/packets` and `/api/history/flows`. Alerts are persisted in SQLite and the latest 200 are reloaded on startup. Existing endpoints and keys are unchanged |