# NetTrack — Context

Local Linux router/gateway bandwidth monitor and captive portal (`python3` + SQLite + `tcpdump` + `nethogs` + `iptables` + `dnsmasq`). Tracks LAN device & host process usage on a 28th-to-27th billing cycle, warns at 80% quota, blocks at 100%, and serves an admin/client portal on port `6054`.

## Architecture & key files

- [nettrack_cli.py](nettrack_cli.py): Primary CLI and multi-threaded HTTP admin dashboard + client portal (port `6054`, AJAX updates, heuristic quota suggestions, vault migration, 400 MB memory watchdog).
- [nettrack_portal.py](nettrack_portal.py): Captive portal firewall sync daemon managing `iptables` rules, 80% warning bypasses, and 100% hard blocks.
- [nettrack_device_daemon.py](nettrack_device_daemon.py): Passive `tcpdump` packet sniffer recording per-MAC/IP traffic with arrival timestamps into `vault.db`.
- [nettrack_daemon.py](nettrack_daemon.py): `nethogs`-based host process traffic monitor.
- [init_db.py](init_db.py): SQLite database schema creation and initialization.
- [setup_gateway.sh](setup_gateway.sh), [reapply_gateway.sh](reapply_gateway.sh), [revert_gateway.sh](revert_gateway.sh): Gateway NAT, IP forwarding, `dnsmasq`, and systemd service lifecycle scripts.
- [fix_dhcp_loop.sh](fix_dhcp_loop.sh), [fix_firewall.sh](fix_firewall.sh), [fix_leases.sh](fix_leases.sh), [fix_services.sh](fix_services.sh), [purge_logs.sh](purge_logs.sh): Operational recovery and maintenance helpers.
- [README.md](README.md), [docs.md](docs.md), [features.md](features.md): Setup, storage/backup probing, and feature documentation.

## Inputs

- Reference (every run): `AGENTS.md`
- Reference (every run): `README.md`
- Reference (every run): `docs.md`
- Working (this run): `nettrack_cli.py`

## Run & verify

```bash
# Syntax check all Python modules (safe, non-destructive)
python3 -m py_compile init_db.py nettrack_cli.py nettrack_daemon.py nettrack_device_daemon.py nettrack_portal.py

# Initialize local SQLite DB (non-root inspection)
python3 init_db.py

# Gateway setup / recovery (modifies host networking — requires root + explicit approval)
sudo ./setup_gateway.sh
sudo ./reapply_gateway.sh
sudo ./revert_gateway.sh
```

## External consumers

- **`/etc/systemd/system/nettrack-dns.service`**: Active systemd unit configured with `ExecStart=/usr/bin/python3 <repo>/nettrack_dns.py` (`Restart=always`). Note: `nettrack_dns.py` is referenced by this unit even though it is not currently present in this working tree — keep the repo path stable and do not break or relocate this directory without updating the unit.
- **Masked gateway units on host**: `nettrack.service`, `nettrack-device.service`, `nettrack-gateway.service`, `nettrack-portal.service`, and `nettrack-web.service` in `/etc/systemd/system/` are currently masked (`/dev/null`) on this host.

## Check

1. `python3 -m py_compile init_db.py nettrack_cli.py nettrack_daemon.py nettrack_device_daemon.py nettrack_portal.py` exits 0.
2. For shell script edits, `bash -n *.sh` exits 0 and no live host firewall/DHCP state is mutated without explicit approval.
