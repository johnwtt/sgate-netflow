#!/bin/sh

cat << 'EOF' > /usr/lib/lua/luci/controller/netflow_config.lua
module("luci.controller.netflow_config", package.seeall)
function index()
    entry({"admin", "network", "netflow_config"}, template("netflow/config"), _("NetFlow Configurator"), 95)
    entry({"admin", "network", "netflow_config_action"}, post_on({ action = "save" }, "action_config"))
end

-- The kernel always exports to the relay on this host; the relay forwards to the collector.
local RELAY_LISTEN = "127.0.0.1:2055"

-- The values below end up in shell commands run as root, so accept only known-good forms.
local function invalid_field(form, available)
    local a, b, c, d = (form.collector_ip or ""):match("^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$")
    if not a or tonumber(a) == 0 or tonumber(a) > 255 or tonumber(b) > 255 or tonumber(c) > 255 or tonumber(d) > 255 then
        return "Collector IP"
    end
    local port = (form.collector_port or ""):match("^%d%d?%d?%d?%d?$")
    if not port or tonumber(port) < 1 or tonumber(port) > 65535 then return "Collector Port" end
    if not ({ ["5"] = true, ["9"] = true, ["10"] = true })[form.protocol] then return "Protocol Version" end
    for _, name in ipairs({ "active_timeout", "inactive_timeout", "maxflows", "sndbuf", "refresh_rate", "timeout_rate", "debug", "promisc", "natevents" }) do
        local value = form[name]
        if value and value ~= "" and not value:match("^%d+$") then return name end
    end
    for iface in (form.interfaces or ""):gmatch("[^,]+") do
        if not available[iface] or not iface:match("^[%w_][%w_.@-]*$") then return "Interfaces to Monitor" end
    end
end

local function list_interfaces()
    local names, set = {}, {}
    local f = io.popen("ls /sys/class/net/ 2>/dev/null")
    if f then
        for line in f:lines() do table.insert(names, line); set[line] = true end
        f:close()
    end
    return names, set
end

function action_config()
    local action = luci.http.formvalue("action")
    if action == "save" then
        local form = {}
        for _, name in ipairs({ "collector_ip", "collector_port", "protocol", "active_timeout", "inactive_timeout", "maxflows", "sndbuf", "refresh_rate", "timeout_rate", "debug", "promisc", "natevents", "interfaces" }) do
            form[name] = luci.http.formvalue(name)
        end
        local _, available = list_interfaces()
        local bad = invalid_field(form, available)
        if bad then
            luci.http.prepare_content("application/json")
            luci.http.write(require("luci.jsonc").stringify({ error = "Nothing was changed. Invalid value: " .. bad }))
            return
        end

        local proto = form.protocol
        local active = form.active_timeout
        local inactive = form.inactive_timeout
        local maxflows = form.maxflows
        local sndbuf = form.sndbuf
        local refrate = form.refresh_rate
        local timeoutrate = form.timeout_rate
        local debug = form.debug
        
        local promisc = form.promisc
        local natevents = form.natevents
        local interfaces = form.interfaces
        
        local function set_sysctl(key, val)
            if val and val ~= "" then os.execute("sysctl -w " .. key .. "=" .. val .. " 2>/dev/null") end
        end
        
        set_sysctl("net.netflow.destination", RELAY_LISTEN)
        set_sysctl("net.netflow.protocol", proto)
        set_sysctl("net.netflow.active_timeout", active)
        set_sysctl("net.netflow.inactive_timeout", inactive)
        set_sysctl("net.netflow.maxflows", maxflows)
        set_sysctl("net.netflow.sndbuf", sndbuf)
        set_sysctl("net.netflow.refresh-rate", refrate)
        set_sysctl("net.netflow.timeout-rate", timeoutrate)
        set_sysctl("net.netflow.debug", debug)
        
        -- Attempt to set sysctls for promisc and natevents if module supports it
        set_sysctl("net.netflow.natevents", natevents)
        set_sysctl("net.netflow.promisc", promisc)
        
        -- Manage iptables rules based on interfaces
        os.execute("iptables-legacy-save | grep -v NETFLOW | iptables-legacy-restore")
        
        if interfaces and interfaces ~= "" then
            -- "-g" leaves NETFLOW_SELECT at the first match, so a packet that enters and leaves
            -- through selected interfaces is counted once.
            os.execute("iptables-legacy -N NETFLOW_COUNT; iptables-legacy -A NETFLOW_COUNT -j NETFLOW")
            os.execute("iptables-legacy -N NETFLOW_SELECT; iptables-legacy -I FORWARD -j NETFLOW_SELECT")
            for iface in string.gmatch(interfaces, '([^,]+)') do
                os.execute("iptables-legacy -A NETFLOW_SELECT -i " .. iface .. " -g NETFLOW_COUNT")
                os.execute("iptables-legacy -A NETFLOW_SELECT -o " .. iface .. " -g NETFLOW_COUNT")
                os.execute("iptables-legacy -I INPUT -i " .. iface .. " -j NETFLOW")
                os.execute("iptables-legacy -I OUTPUT -o " .. iface .. " -j NETFLOW")
                if promisc == "1" then
                    os.execute("ip link set " .. iface .. " promisc on")
                else
                    os.execute("ip link set " .. iface .. " promisc off")
                end
            end
        else
            -- Global monitor
            os.execute("iptables-legacy -I FORWARD -j NETFLOW")
            os.execute("iptables-legacy -I INPUT -j NETFLOW")
            os.execute("iptables-legacy -I OUTPUT -j NETFLOW")
        end
        
        local f = io.open("/etc/netflow_interfaces", "w")
        if f then f:write(interfaces or ""); f:close() end
        local f2 = io.open("/etc/netflow_promisc", "w")
        if f2 then f2:write(promisc or "0"); f2:close() end
        local f3 = io.open("/etc/netflow_natevents", "w")
        if f3 then f3:write(natevents or "0"); f3:close() end
        
        -- procd restarts the relay only if its address changed, or starts it if it is stopped.
        local rc = os.execute("touch /etc/config/netflow_forwarder && uci set netflow_forwarder.main=relay"
            .. " && uci set netflow_forwarder.main.collector_ip=" .. form.collector_ip
            .. " && uci set netflow_forwarder.main.collector_port=" .. form.collector_port
            .. " && uci commit netflow_forwarder && /etc/init.d/netflow_forwarder reload")
        
        luci.http.prepare_content("application/json")
        luci.http.write(require("luci.jsonc").stringify(
            (rc == 0 or rc == true) and { ok = true } or { error = "Kernel settings applied, but the relay could not be updated" }))
    else
        local function get_sysctl(key)
            local f = io.popen("sysctl -n " .. key .. " 2>/dev/null")
            if f then
                local val = f:read("*l")
                f:close()
                return val and val:gsub("%s+", "") or ""
            end
            return ""
        end
        
        local function get_file(path)
            local f = io.open(path, "r")
            if f then local c = f:read("*l"); f:close(); return c or "" end
            return ""
        end
        
        local uci = require("luci.model.uci").cursor()
        local conf = {
            collector_ip = uci:get("netflow_forwarder", "main", "collector_ip") or "10.0.12.30",
            collector_port = uci:get("netflow_forwarder", "main", "collector_port") or "2055",
            protocol = get_sysctl("net.netflow.protocol"),
            active_timeout = get_sysctl("net.netflow.active_timeout"),
            inactive_timeout = get_sysctl("net.netflow.inactive_timeout"),
            maxflows = get_sysctl("net.netflow.maxflows"),
            sndbuf = get_sysctl("net.netflow.sndbuf"),
            refresh_rate = get_sysctl("net.netflow.refresh-rate"),
            timeout_rate = get_sysctl("net.netflow.timeout-rate"),
            debug = get_sysctl("net.netflow.debug"),
            interfaces = get_file("/etc/netflow_interfaces"),
            promisc = get_file("/etc/netflow_promisc"),
            natevents = get_file("/etc/netflow_natevents")
        }
        
        conf.available_interfaces = list_interfaces()
        
        local f = io.popen("ps w | grep '[/]root/netflow_forwarder [0-9]'")
        local status = f:read("*a")
        f:close()
        conf.relay_status = status ~= "" and ("Running:\n" .. status) or "Stopped"
        
        luci.http.prepare_content("application/json")
        luci.http.write(require("luci.jsonc").stringify(conf))
    end
end
EOF

cat << 'EOF' > /usr/lib/lua/luci/view/netflow/config.htm
<%+header%>
<h2><a id="content" name="content">NetFlow Configurator</a></h2>
<div class="cbi-map">
    <fieldset class="cbi-section">
        <legend>Configuration Parameters</legend>
        
        <div class="cbi-value">
            <label class="cbi-value-title">Collector IP</label>
            <div class="cbi-value-field"><input type="text" class="cbi-input-text" id="nf_collector_ip" /><div class="cbi-value-description">The relay sends flow records here</div></div>
        </div>
        <div class="cbi-value">
            <label class="cbi-value-title">Collector Port (TCP)</label>
            <div class="cbi-value-field"><input type="text" class="cbi-input-text" id="nf_collector_port" /></div>
        </div>
        <div class="cbi-value">
            <label class="cbi-value-title">Protocol Version</label>
            <div class="cbi-value-field"><input type="text" class="cbi-input-text" id="nf_proto" /><div class="cbi-value-description">Supported: 5, 9, 10</div></div>
        </div>
        <div class="cbi-value">
            <label class="cbi-value-title">Active Timeout (min)</label>
            <div class="cbi-value-field"><input type="text" class="cbi-input-text" id="nf_active" /></div>
        </div>
        <div class="cbi-value">
            <label class="cbi-value-title">Inactive Timeout (sec)</label>
            <div class="cbi-value-field"><input type="text" class="cbi-input-text" id="nf_inactive" /></div>
        </div>
        <div class="cbi-value">
            <label class="cbi-value-title">Max Flows (maxflows)</label>
            <div class="cbi-value-field"><input type="text" class="cbi-input-text" id="nf_maxflows" /><div class="cbi-value-description">Max concurrent flows</div></div>
        </div>
        <div class="cbi-value">
            <label class="cbi-value-title">Socket Buffer (sndbuf)</label>
            <div class="cbi-value-field"><input type="text" class="cbi-input-text" id="nf_sndbuf" /><div class="cbi-value-description">UDP send buffer size in bytes</div></div>
        </div>
        <div class="cbi-value">
            <label class="cbi-value-title">Template Refresh (pkts)</label>
            <div class="cbi-value-field"><input type="text" class="cbi-input-text" id="nf_ref" /><div class="cbi-value-description">v9/IPFIX template refresh rate</div></div>
        </div>
        <div class="cbi-value">
            <label class="cbi-value-title">Template Timeout (min)</label>
            <div class="cbi-value-field"><input type="text" class="cbi-input-text" id="nf_time" /><div class="cbi-value-description">v9/IPFIX template timeout</div></div>
        </div>
        <div class="cbi-value">
            <label class="cbi-value-title">Debug Logging</label>
            <div class="cbi-value-field">
                <select class="cbi-input-select" id="nf_debug">
                    <option value="0">0 - Disabled</option>
                    <option value="1">1 - Enabled</option>
                </select>
                <div class="cbi-value-description">Logs NetFlow engine debug to dmesg</div>
            </div>
        </div>
        
        <div class="cbi-value">
            <label class="cbi-value-title">NAT Events (NEL)</label>
            <div class="cbi-value-field">
                <input type="checkbox" id="nf_natevents" value="1" />
                <div class="cbi-value-description">Log Network Address Translation events (Requires Protocol v9/IPFIX)</div>
            </div>
        </div>
        
        <div class="cbi-value">
            <label class="cbi-value-title">Promiscuous Mode</label>
            <div class="cbi-value-field">
                <input type="checkbox" id="nf_promisc" value="1" />
                <div class="cbi-value-description">Put selected interfaces into promiscuous mode to capture ALL raw traffic on the segment</div>
            </div>
        </div>
        
        <div class="cbi-value">
            <label class="cbi-value-title">Interfaces to Monitor</label>
            <div class="cbi-value-field">
                <select id="nf_interfaces" multiple="multiple" style="width:250px; height:200px;">
                </select>
                <div class="cbi-value-description">Hold <strong>CTRL</strong> to select multiple interfaces.<br/><em>Note: If you leave this completely unselected, the system will fallback to Monitoring Everything (Global mode).</em></div>
            </div>
        </div>

        <br/>
        <button class="btn cbi-button cbi-button-apply" onclick="nfSave()">Apply & Restart Service</button>
    </fieldset>

    <fieldset class="cbi-section">
        <legend>Relay Status</legend>
        <pre id="nf_status">Loading...</pre>
    </fieldset>
</div>
<script type="text/javascript">
function nfLoad() {
    XHR.get('<%=url("admin/network/netflow_config_action")%>', {action: 'status'}, function(x, res) {
        if(res) {
            document.getElementById('nf_collector_ip').value = res.collector_ip || '';
            document.getElementById('nf_collector_port').value = res.collector_port || '';
            document.getElementById('nf_proto').value = res.protocol || '';
            document.getElementById('nf_active').value = res.active_timeout || '';
            document.getElementById('nf_inactive').value = res.inactive_timeout || '';
            document.getElementById('nf_maxflows').value = res.maxflows || '';
            document.getElementById('nf_sndbuf').value = res.sndbuf || '';
            document.getElementById('nf_ref').value = res.refresh_rate || '';
            document.getElementById('nf_time').value = res.timeout_rate || '';
            document.getElementById('nf_debug').value = res.debug || '0';
            document.getElementById('nf_natevents').checked = (res.natevents === "1");
            document.getElementById('nf_promisc').checked = (res.promisc === "1");
            document.getElementById('nf_status').innerText = res.relay_status || 'Unknown';
            
            var sel = document.getElementById('nf_interfaces');
            sel.innerHTML = '';
            var saved_ifs = (res.interfaces || "").split(",");
            if(res.available_interfaces) {
                for(var i=0; i<res.available_interfaces.length; i++) {
                    var iface = res.available_interfaces[i];
                    var opt = document.createElement('option');
                    opt.value = iface;
                    opt.text = iface;
                    if(saved_ifs.indexOf(iface) !== -1) opt.selected = true;
                    sel.appendChild(opt);
                }
            }
        }
    });
}
function nfSave() {
    var sel = document.getElementById('nf_interfaces');
    var selected = [];
    for(var i=0; i<sel.options.length; i++) {
        if(sel.options[i].selected) selected.push(sel.options[i].value);
    }
    
    var data = {
        action: 'save',
        collector_ip: document.getElementById('nf_collector_ip').value.trim(),
        collector_port: document.getElementById('nf_collector_port').value.trim(),
        protocol: document.getElementById('nf_proto').value,
        active_timeout: document.getElementById('nf_active').value,
        inactive_timeout: document.getElementById('nf_inactive').value,
        maxflows: document.getElementById('nf_maxflows').value,
        sndbuf: document.getElementById('nf_sndbuf').value,
        refresh_rate: document.getElementById('nf_ref').value,
        timeout_rate: document.getElementById('nf_time').value,
        debug: document.getElementById('nf_debug').value,
        natevents: document.getElementById('nf_natevents').checked ? "1" : "0",
        promisc: document.getElementById('nf_promisc').checked ? "1" : "0",
        interfaces: selected.join(",")
    };
    XHR.post('<%=url("admin/network/netflow_config_action")%>', data, function(x, res) {
        alert(res && res.ok ? "Configuration Applied!" : (res && res.error) || "Save failed. Reload the page and try again.");
        setTimeout(nfLoad, 1000);
    });
}
nfLoad();
</script>
<%+footer%>
EOF

cat << 'EOF' > /etc/init.d/netflow_forwarder
#!/bin/sh /etc/rc.common
# After netflow_socket, before the kernel module gets its rules in rc.local (95).
START=91
STOP=10
USE_PROCD=1

start_service() {
    local ip port
    config_load netflow_forwarder
    config_get ip main collector_ip 10.0.12.30
    config_get port main collector_port 2055

    procd_open_instance
    procd_set_param command /root/netflow_forwarder 2055 "$ip" "$port"
    procd_set_param respawn 3600 5 0  # 0: never give up
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}

# Before a reboot, have the kernel export the flows it still holds, so they reach the buffer file.
shutdown() {
    sysctl -w net.netflow.flush=1 >/dev/null 2>&1
    sleep 1
    stop
}
EOF

cat << 'EOF' > /etc/init.d/netflow_socket
#!/bin/sh /etc/rc.common
# Keeps the relay's receiving socket open while the relay restarts.
START=90
STOP=11
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /root/netflow_forwarder --hold-socket
    procd_set_param respawn 3600 5 0
    procd_set_param stderr 1
    procd_close_instance
}
EOF
chmod 755 /etc/init.d/netflow_forwarder /etc/init.d/netflow_socket
rm -f /etc/rc.d/S??netflow_forwarder /etc/rc.d/S??netflow_socket
/etc/init.d/netflow_socket enable
/etc/init.d/netflow_forwarder enable
rm -rf /tmp/luci-indexcache*
rm -rf /tmp/luci-modulecache*
