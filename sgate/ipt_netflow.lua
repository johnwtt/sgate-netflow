module("luci.controller.ipt_netflow", package.seeall)
function index()
    entry({"admin", "network", "ipt_netflow"}, template("ipt_netflow/realtime"), _("NetFlow"), 90)
    entry({"admin", "network", "ipt_netflow", "csv_data"}, call("action_csv_data"))
    entry({"admin", "network", "ipt_netflow", "arp_map"}, call("action_arp_map"))
    entry({"admin", "network", "ipt_netflow", "graph_data"}, call("action_graph_data"))
    entry({"admin", "network", "ipt_netflow", "iface_map"}, call("action_iface_map"))
    entry({"admin", "network", "ipt_netflow", "dns_lookup"}, call("action_dns_lookup"))
end
function action_csv_data()
    luci.http.prepare_content("text/plain")
    luci.http.write("ts,1,2,src_ip,dst_ip,sport,dport,proto,8,9,10,11,bytes,13,14,in_idx,out_idx\n")
    
    local f = io.open("/proc/net/stat/ipt_netflow_flows", "r")
    if f then
        for line in f:lines() do
            if not line:match("^#") then
                local id, hash, _, devs, proto, src, dst, nh, flags, pkts, bytes, ts = line:match("^(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)")
                if id then
                    local in_idx, out_idx = devs:match("^(%-?%d+),(%-?%d+)$")
                    local src_ip, sport = src:match("^([^,]+),(%d+)$")
                    local dst_ip, dport = dst:match("^([^,]+),(%d+)$")
                    
                    if src_ip and dst_ip then
                        local proto_name = "TCP"
                        if proto == "17" then proto_name = "UDP" 
                        elseif proto == "1" then proto_name = "ICMP" 
                        elseif proto ~= "6" then proto_name = proto end
                        
                        local cols = {
                            id, "1", "2", src_ip, dst_ip, sport, dport, proto_name,
                            "8", "9", "10", "11", bytes, "13", "14", in_idx, out_idx
                        }
                        luci.http.write(table.concat(cols, ",") .. "\n")
                    end
                end
            end
        end
        f:close()
    end
end
function action_arp_map()
    luci.http.prepare_content("application/json")
    local arp = {}
    for line in io.lines("/proc/net/arp") do
        local ip, _, _, mac = line:match("^(%S+)%s+(%S+)%s+(%S+)%s+(%S+)")
        if ip and mac and mac ~= "00:00:00:00:00:00" then arp[ip] = mac end
    end
    luci.http.write(require("luci.jsonc").stringify(arp))
end
function action_graph_data()
    luci.http.prepare_content("application/json")
    local bps = 0
    local f = io.open("/proc/net/stat/ipt_netflow", "r")
    if f then
        for line in f:lines() do
            local rate = line:match("Rate:%s+(%d+)%s+bits/sec")
            if rate then
                bps = tonumber(rate)
                break
            end
        end
        f:close()
    end
    luci.http.write('{"bps": ' .. bps .. '}')
end
function action_iface_map()
    luci.http.prepare_content("application/json")
    luci.http.write('{"2": "eth0", "3": "eth1", "4": "eth2", "-1": "fortinet"}')
end

function action_dns_lookup()
    luci.http.prepare_content("application/json")
    local ips_str = luci.http.formvalue("ips")
    if not ips_str or ips_str == "" then
        luci.http.write('{}')
        return
    end

    local ips = {}
    for ip in ips_str:gmatch("([^,]+)") do
        table.insert(ips, ip)
    end

    local ubus = require "ubus"
    local conn = ubus.connect()
    if not conn then
        luci.http.write('{}')
        return
    end

    local res = conn:call("network.rrdns", "lookup", { addrs = ips, timeout = 5000 })
    if res then
        luci.http.write(require("luci.jsonc").stringify(res))
    else
        luci.http.write('{}')
    end
end
