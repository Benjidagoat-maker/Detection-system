# Snort Support & Suricata Parity Guide

While **Suricata** is the primary IDS/IPS engine in this repository (due to native multithreading, built-in `eve.json` structured telemetry, and seamless `AF_PACKET`/`NFQUEUE` integration), full configuration templates and equivalent local rules are included for **Snort 3 / Snort 2**.

## Included Snort Artifacts
- Config template: [`config/snort/snort.lua.tmpl`](../config/snort/snort.lua.tmpl)
- Parity rule set: [`rules/snort-local.rules`](../rules/snort-local.rules)

## Installing & Running Snort on Ubuntu/Debian

```bash
# Optional automated install during setup:
sudo ./scripts/setup_ids.sh --with-snort

# Validate Snort config & local rules:
sudo snort -T -c /etc/snort/snort.lua -R /etc/snort/rules/snort-local.rules

# Run Snort in passive IDS mode (console + JSON alerts):
sudo snort -c /etc/snort/snort.lua -R /etc/snort/rules/snort-local.rules -i eth0 -A alert_json -l /var/log/snort

# Run Snort 3 in inline IPS mode using NFQUEUE:
sudo snort -c /etc/snort/snort.lua -R /etc/snort/rules/snort-local.rules --daq nfq --daq-mode inline -Q
```

> Note: Some Ubuntu/Debian releases ship Snort 2.9 in default `apt` repositories rather than Snort 3. If `snort --version` reports `2.9.x`, use `/etc/snort/snort.conf` and replace the Snort 3 sticky buffer `http_header:field user-agent;` in `rules/snort-local.rules` with `content:"User-Agent|3a|"; http_header; content:"Nmap Scripting Engine"; nocase; http_header;`.

## Rule Syntax Translation Summary (Suricata vs. Snort 3)

| Feature | Suricata (`custom-ids.rules`) | Snort 3 (`snort-local.rules`) |
|---|---|---|
| Sticky HTTP User-Agent | `http.user_agent; content:"...";` | `http_header:field user-agent; content:"...";` |
| Content Modifiers | `content:"..."; nocase;` (semicolon) | `content:"...",nocase;` (comma-separated inside option) |
| Rate Thresholding | `threshold:type both, track by_src, count 15, seconds 5;` | `detection_filter:track by_src, count 15, seconds 5;` |
| TCP Flag Masking | `flags:FPU,12;` | `flags:FPU;` |
| Inline IPS Queueing | `suricata -q 0` + `drop` rules | `snort --daq nfq --daq-mode inline -Q` + `drop` rules |
