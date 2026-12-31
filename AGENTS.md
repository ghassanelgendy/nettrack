# NetTrack

Local Linux gateway bandwidth monitor, per-process traffic tracker, and captive-portal quota manager backed by SQLite, `tcpdump`, `nethogs`, `iptables`, and `dnsmasq`.

## Where things live

| Path | What it holds |
|---|---|
| [CONTEXT.md](CONTEXT.md) | Architecture, daemons, gateway scripts, external systemd consumers, and checks |
| [README.md](README.md) | Prerequisites, installation, and gateway setup guide |
| [docs.md](docs.md) | Detailed architecture (80% warning bypass, 28th billing cycle, pool redistribution, vault storage) |
| [features.md](features.md) | Implemented features and custom configuration notes |
| [nettrack_cli.py](nettrack_cli.py) | Main CLI and web dashboard/portal server (port `6054`) |
| [nettrack_portal.py](nettrack_portal.py) | Captive portal & `iptables` quota enforcement daemon |
| [nettrack_device_daemon.py](nettrack_device_daemon.py) | `tcpdump` MAC/IP traffic sniffer daemon |
| [nettrack_daemon.py](nettrack_daemon.py) | `nethogs` per-process bandwidth daemon |
| [init_db.py](init_db.py) | SQLite schema initializer |
| [setup_gateway.sh](setup_gateway.sh) | Root gateway/DHCP/NAT/systemd installer |

## Route by task

| If you are | Go to | Then stop at |
|---|---|---|
| Editing portal, dashboard, or quota logic | [CONTEXT.md](CONTEXT.md) then [nettrack_cli.py](nettrack_cli.py) / [nettrack_portal.py](nettrack_portal.py) | `python3 -m py_compile *.py` |
| Changing packet/process sniffers or DB schema | [nettrack_device_daemon.py](nettrack_device_daemon.py), [nettrack_daemon.py](nettrack_daemon.py), [init_db.py](init_db.py) | Confirm 28th-day cycle & vault path handling |
| Touching firewall, NAT, or DHCP scripts | [setup_gateway.sh](setup_gateway.sh), [reapply_gateway.sh](reapply_gateway.sh), [revert_gateway.sh](revert_gateway.sh) | Always verify `dnsmasq --test` and check systemd impact |

## Safety rule

Changes to gateway/firewall scripts or daemon entrypoints affect host networking and systemd units (see external consumers in [CONTEXT.md](CONTEXT.md)). Never run `sudo` firewall or DHCP scripts without explicit confirmation.
