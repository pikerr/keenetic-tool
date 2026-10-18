# Deep-Dive Diagnostics & Practical Recipes

Use this reference **only** when standard synthetic diagnosis (`keen doctor --json`) is inconclusive or when specific physical/tunnel subsystems need hands-on verification.

---

## 1. WireGuard / AmneziaWG Tunnel Verification

When internet is down for devices under a VPN policy, or traffic across a tunnel stalls:

### Step 1. Check Tunnel Status & Handshakes
```bash
keen wg
# or machine-readable JSON:
keen wg --json
```

**Evaluation Checklist:**
- **Handshake age:**
  - `<= 2m 30s`: Tunnel is alive and renegotiating normally.
  - `> 3m` or `never`: Remote endpoint is unresponsive, keys mismatch, or ISP/DPI is dropping handshake packets.
- **Traffic RX / TX:**
  - `TX > 0` and `RX == 0` (or minimal): Packets leave router, but server does not answer (blocked port, endpoint down, or routing loop).
  - `TX == 0`: Local traffic is not reaching tunnel interface (check routing policy / interface priorities).

### Step 2. Restart or Reconnect Tunnel Interface
If handshake stalled or peer state is wedged in memory:
```bash
# Bounce interface
keen cmd "interface Wireguard0 down"
keen cmd "interface Wireguard0 up"

# Verify link state
keen interfaces -t wireguard
```

### Step 3. Ping Remote Endpoint & Ping-Check
```bash
# Test ICMP directly from router
keen ping <server-ip> -c 3

# Check automated watchdog profile
keen pingcheck list
```

---

## 2. Wi-Fi Physical Layer & Signal Quality

`keen doctor` detects client flapping (reconnects/deauths), but does not analyze radio frequency (RF) metrics. When a wireless client experiences high latency, packet loss, or poor speed:

### Step 1. Inspect Associated Wi-Fi Stations
```bash
keen wifi
```

### Step 2. Evaluate Wireless Health Thresholds
Inspect the output against these physical metrics:
- **`rssi` (Signal Strength):**
  - `>= -65 dBm`: Excellent signal.
  - `-66 to -75 dBm`: Acceptable for IoT and general browsing.
  - `< -75 dBm` (e.g. `-80 dBm`): **Critical.** Insufficient coverage. Client will drop packets, drop to low MCS rates, or flap.
- **`txss` / `rxss` (MCS Stream Rates):**
  - Rapid fluctuations or drop to single Mbps indicate heavy RF interference or obstructions.
- **`txerror` / Retries:**
  - Steadily growing error counter confirms co-channel interference or hidden node collision.

---

## 3. Practical Playbooks (Living Recipes)

*This section collects field-tested remediation recipes. Add new scenarios as infrastructure evolves.*

### Recipe: IoT / Smart Home Cloud Disconnects (Port Blocks under VPN)
**Symptom:** IoT devices (Tuya, Aqara, Ajax, cameras) show offline in mobile apps while home internet works.
- **Diagnostic check:** `keen doctor --json` shows `unreplied traffic` to MQTT/HTTPS ports on devices with `[Policy1]`.
- **Fix:** Move device from VPN policy to direct ISP policy (`Main`):
  ```bash
  keen client set-policy <device-ip-or-mac> Main
  ```
