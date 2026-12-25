# NetFlow on Sgate

NetFlow/IPFIX export for Sgate (OpenWrt 23.05.3, x86_64, kernel 5.15.150).

```
iptables NETFLOW rules -> ipt_NETFLOW (IPFIX) -> 127.0.0.1:2055/udp -> relay -> collector:2055/tcp
```

The relay turns each flow into one CSV row and keeps it in a 192 MB file on disk until the
collector confirms it. The collector is not part of this repository.

How it works on Sgate and in its web interface: [docs/SGATE_NETFLOW.md](docs/SGATE_NETFLOW.md)
(Vietnamese: [docs/SGATE_NETFLOW_vi.docx](docs/SGATE_NETFLOW_vi.docx)).

## Contents

| Path | Purpose | Location on Sgate |
|---|---|---|
| `sgate/netflow_forwarder.cpp` | Relay source; row format and build command are at the top | |
| `sgate/netflow_forwarder_x86_64` | Built relay | `/root/netflow_forwarder` |
| `sgate/deploy_netflow_final.sh` | Installs the settings page and the `netflow_forwarder` and `netflow_socket` services | run once on Sgate |
| `sgate/ipt_netflow.init` | Sets the kernel module's export options at startup | `/etc/init.d/ipt_netflow` |
| `sgate/ipt_netflow.lua` | Live traffic page, controller | `/usr/lib/lua/luci/controller/` |
| `sgate/realtime.htm` | Live traffic page, view | `/usr/lib/lua/luci/view/ipt_netflow/` |
| `sgate/ipt_netflow_acl.json`, `sgate/luci-app-ipt-netflow-menu.json` | LuCI permissions and menu entry | |
| `sgate/netflow_forwarder.py` | Previous relay, for reference; it does not match the current collector | |
| `ipt-netflow/openwrt/` | OpenWrt package for the kernel module, with patches | |
| `packages/` | Built kernel module and iptables extension | |
| `docs/` | Reports and protocol notes; the reports predate the C++ relay | |

## Install

1. Install both files in `packages/` with `opkg install`.
2. Copy the files to the locations above. Make the relay and `ipt_netflow` executable.
3. Create the directory `/usr/lib/lua/luci/view/netflow`, then run `deploy_netflow_final.sh` on Sgate.
4. Add the rules to `/etc/rc.local`, before `exit 0`:

   ```sh
   modprobe ipt_NETFLOW
   iptables-legacy -I FORWARD -j NETFLOW
   iptables-legacy -I INPUT -j NETFLOW
   iptables-legacy -I OUTPUT -j NETFLOW
   ```

   Add them in this one place only. A second set, for example through `iptables` (nft), counts
   every packet twice.
5. Enable `ipt_netflow` and reboot, or start `netflow_socket`, `netflow_forwarder` and
   `ipt_netflow` by hand.
6. Set the collector address in LuCI under Network > NetFlow Configurator.
