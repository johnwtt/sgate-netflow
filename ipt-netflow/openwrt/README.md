# ipt-netflow OpenWrt Package & Module Build Structure

This folder contains the complete **OpenWrt package definition, kernel patches, init scripts, and LuCI web dashboard controller** for `ipt-netflow 2.5.1`.

---

## 📁 Directory Structure

```text
ipt-netflow-upstream-structure/
└── openwrt/
    ├── Makefile                   # OpenWrt Package Build Recipe (with NAT events, MAC, VLAN, Promisc flags)
    ├── ipt_netflow.init           # OpenWrt Init Service (/etc/init.d/ipt_netflow)
    ├── ipt_netflow.lua            # LuCI Controller (/usr/lib/lua/luci/controller/ipt_netflow.lua)
    ├── realtime.htm               # LuCI Realtime Dashboard Template (/usr/lib/lua/luci/view/ipt_netflow/realtime.htm)
    ├── ipt_netflow_acl.json       # LuCI ACL Permissions (/usr/share/acl.d/ipt_netflow_acl.json)
    ├── README.md                  # Structure Documentation
    └── patches/
        └── 003-fix-ipt-netflow.patch # Kernel 5.15+ symbol visibility fix for sk_error_report
```

---

## 🚀 How to Use in OpenWrt SDK / Build Root

1. Copy the `openwrt` package directory into your OpenWrt build root:
   ```bash
   cp -r openwrt/ ${OPENWRT_BUILD_ROOT}/package/network/ipt-netflow
   ```

2. Select the package in OpenWrt `menuconfig`:
   ```bash
   make menuconfig
   # Select: Network -> Netflow -> kmod-ipt-netflow
   # Select: Network -> Netflow -> iptables-mod-netflow
   ```

3. Build the package:
   ```bash
   make package/network/ipt-netflow/compile V=s
   ```
