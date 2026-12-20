# netinfo.py — чтение LAN/DHCP/ARP/Wi-Fi клиентов с роутера и сборка списка устройств
import ipaddress

from .router import local_mac, parse_xml_instances

LAN_VIEW = "lanMgrIpv4"
LAN_CFG = ("Localnet_LanMgrIpv4_DHCPBasicCfg_lua.lua", "OBJ_Br0AndDhcpsHosCfg_ID")
DHCP_HOSTS = ("Localnet_LanMgrIpv4_DHCPHostInfo_lua.lua", "OBJ_DHCPHOSTINFO_ID")
ARP_VIEW, ARP_TAG, ARP_BOX = "arpTable", "arp_arptable_lua.lua", "OBJ_GETARPINST_ID"
WLAN_STAT = ("localNetStatus", "wlan_client_stat_lua.lua")


def get_lan_cfg(r):
    tag, box = LAN_CFG
    insts = parse_xml_instances(r.get_data(LAN_VIEW, tag), box)
    if not insts:
        return None
    d = insts[0]
    return {
        "ip": d.get("IPAddr", ""),
        "mask": d.get("SubMask") or d.get("SubnetMask") or "255.255.255.0",
        "min": d.get("MinAddress", ""),
        "max": d.get("MaxAddress", ""),
        "dns1": d.get("DNSServer1", ""),
        "lease": d.get("LeaseTime", ""),
        "enabled": d.get("ServerEnable", "1"),
    }


def ip_in_lan(ip, lan):
    if not ip or not lan or not lan.get("ip") or not lan.get("mask"):
        return False
    try:
        net = ipaddress.ip_network(f"{lan['ip']}/{lan['mask']}", strict=False)
        addr = ipaddress.ip_address(ip)
        return addr in net and str(addr) != lan["ip"]
    except ValueError:
        return False


def get_dhcp_hosts(r):
    tag, box = DHCP_HOSTS
    insts = parse_xml_instances(r.get_data(LAN_VIEW, tag), box)
    if insts is None:
        return []
    out = []
    for d in insts:
        out.append({
            "inst_id": d.get("_InstID", ""),
            "hostname": (d.get("HostName") or "").strip(),
            "ip": (d.get("IPAddr") or "").strip(),
            "mac": (d.get("MACAddr") or "").strip().lower(),
            "port": (d.get("PhyPortName") or "").strip(),
            "lease": (d.get("ExpiredTime") or "").strip(),
        })
    return out


def get_arp_table(r):
    insts = parse_xml_instances(r.get_data(ARP_VIEW, ARP_TAG), ARP_BOX)
    if insts is None:
        return {}
    out = {}
    for d in insts:
        ip = (d.get("DestIP") or "").strip()
        mac = (d.get("MACAddr") or "").strip().lower()
        if not ip or not mac:
            continue
        out[ip] = {"mac": mac, "status": (d.get("Status") or "").strip(),
                   "iface": (d.get("Interface") or "").strip()}
    return out


def get_wifi_clients(r):
    view, tag = WLAN_STAT
    xml = r.get_data(view, tag)
    aps = parse_xml_instances(xml, "OBJ_WLANAP_ID") or []
    names = {a.get("_InstID", ""): a.get("ESSID", "") for a in aps}
    insts = parse_xml_instances(xml, "OBJ_WLAN_AD_ID")
    if insts is None:
        return []
    out = []
    for d in insts:
        alias = (d.get("AliasName") or "").strip()
        out.append({
            "mac": (d.get("MACAddress") or "").strip().lower(),
            "ip": (d.get("IPAddress") or "").strip(),
            "alias": alias,
            "essid": names.get(alias, alias),
            "hostname": (d.get("HostName") or "").strip(),
            "rssi": (d.get("RSSI") or "").strip(),
            "mode": (d.get("CurrentMode") or "").strip(),
        })
    return out


def collect_devices(r):
    """Объединяет DHCP-аренды, ARP и Wi-Fi клиентов в один список устройств."""
    lan = get_lan_cfg(r) or {}
    hosts = get_dhcp_hosts(r)
    arp = get_arp_table(r)
    wifi = get_wifi_clients(r)
    mac_self = local_mac(r.gw)
    gw_ip = lan.get("ip", "")
    gw_mac = (arp.get(gw_ip) or {}).get("mac", "")
    devs = {}

    def slot(mac):
        return devs.setdefault(mac, {
            "mac": mac, "ip": "", "name": "", "hostname": "", "port": "",
            "lease": "", "arp": False, "wifi": False, "rssi": "", "essid": "",
            "mode": "", "online": False,
        })

    for h in hosts:
        if not h["mac"]:
            continue
        d = slot(h["mac"])
        d["ip"] = h["ip"] or d["ip"]
        d["hostname"] = h["hostname"] or d["hostname"]
        d["port"] = h["port"] or d["port"]
        d["lease"] = h["lease"]

    for ip, a in arp.items():
        mac = a["mac"]
        if not mac or mac == "00:00:00:00:00:00":
            continue
        # ARP на ONT содержит и WAN-шлюз провайдера (другая подсеть) — таких не берём в LAN-устройства
        if lan.get("ip") and not ip_in_lan(ip, lan):
            continue
        d = slot(mac)
        if a["status"] == "1":
            d["arp"] = True
            if ip:
                d["ip"] = ip
        elif not d["ip"]:
            d["ip"] = ip

    for w in wifi:
        if not w["mac"]:
            continue
        d = slot(w["mac"])
        d["wifi"] = True
        if w["ip"] and w["ip"] != "0.0.0.0":
            d["ip"] = w["ip"]
        if w["essid"]:
            d["essid"] = w["essid"]
        if w["rssi"]:
            d["rssi"] = w["rssi"]
        if w["mode"]:
            d["mode"] = w["mode"]
        if w["hostname"] and not d["hostname"]:
            d["hostname"] = w["hostname"]

    for d in devs.values():
        d["name"] = d["hostname"] or d["essid"] or d["mac"]
        d["online"] = bool(d["arp"] or d["wifi"])
        d["is_self"] = bool(mac_self and d["mac"] == mac_self.lower())
        d["is_router"] = bool((gw_mac and d["mac"] == gw_mac)
                              or (gw_ip and d["ip"] == gw_ip))
        if d["is_router"]:
            d["name"] = d["name"] if d["hostname"] else "роутер"

    def key(d):
        try:
            return tuple(int(x) for x in d["ip"].split(".")) if d["ip"] else (999,)
        except ValueError:
            return (999,)

    return sorted(devs.values(), key=key)


def find_self_ip(r):
    """IP этого мака в основной LAN (по DHCP-хостам), даже если сидим за Tenda."""
    mac = local_mac(r.gw).lower()
    if not mac:
        return ""
    for h in get_dhcp_hosts(r):
        if h["mac"].lower() == mac:
            return h["ip"]
    return ""
