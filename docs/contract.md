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
