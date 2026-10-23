from __future__ import annotations

import pytest
from keentool.wg import parse_wireguard_conf, WireguardConfig
from keentool.cli import build_parser, _normalize_argv
from keentool.client import KeeneticClient


SYNTHETIC_WG_CONF = """
[Interface]
PrivateKey = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
Address = 10.0.0.2/32
DNS = 1.1.1.1, 8.8.8.8
MTU = 1420
ListenPort = 51820
# AmneziaWG parameters
Jc = 4
Jmin = 50
Jmax = 1000
S1 = 15
S2 = 25
H1 = 1
H2 = 2
H3 = 3
H4 = 4

[Peer]
PublicKey = bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
PresharedKey = cccccccccccccccccccccccccccccccccccccccc
Endpoint = 198.51.100.1:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""


def test_parse_wireguard_conf():
    cfg = parse_wireguard_conf(SYNTHETIC_WG_CONF)
    assert cfg.private_key == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    assert cfg.address == "10.0.0.2/32"
    assert cfg.dns == ["1.1.1.1", "8.8.8.8"]
    assert cfg.mtu == 1420
    assert cfg.listen_port == 51820
    assert cfg.jc == 4
    assert cfg.jmin == 50
    assert cfg.jmax == 1000
    assert cfg.s1 == 15
    assert cfg.s2 == 25
    assert cfg.h1 == 1
    assert cfg.h4 == 4
    assert len(cfg.peers) == 1

    peer = cfg.peers[0]
    assert peer.public_key == "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    assert peer.endpoint == "198.51.100.1:51820"
    assert peer.preshared_key == "cccccccccccccccccccccccccccccccccccccccc"
    assert peer.allowed_ips == ["0.0.0.0/0", "::/0"]
    assert peer.persistent_keepalive == 25


def test_cli_parser_new_subcommands():
    parser = build_parser()

    # 1. client subcommands
    args_cl = parser.parse_args(["client", "register", "aa:bb:cc:11:22:33", "--name", "Workstation", "--ip", "192.168.1.50", "--policy", "Policy1"])
    assert args_cl.command == "client"
    assert args_cl.client_action == "register"
    assert args_cl.mac == "aa:bb:cc:11:22:33"
    assert args_cl.name == "Workstation"
    assert args_cl.ip == "192.168.1.50"
    assert args_cl.policy == "Policy1"

    args_pol_set = parser.parse_args(["client", "set-policy", "192.168.1.50", "Policy1"])
    assert args_pol_set.command == "client"
    assert args_pol_set.client_action == "set-policy"
    assert args_pol_set.target == "192.168.1.50"
    assert args_pol_set.policy == "Policy1"

    # 2. policy subcommands
    args_p_list = parser.parse_args(["policy", "list"])
    assert args_p_list.command == "policy"
    assert args_p_list.policy_action == "list"

    args_p_create = parser.parse_args(["policy", "create", "VPN-Policy", "-d", "Custom VPN"])
    assert args_p_create.command == "policy"
    assert args_p_create.name == "VPN-Policy"
    assert args_p_create.description == "Custom VPN"

    args_p_enable = parser.parse_args(["policy", "enable", "VPN-Policy", "Wireguard0"])
    assert args_p_enable.command == "policy"
    assert args_p_enable.policy_action == "enable"
    assert args_p_enable.interface == "Wireguard0"

    args_p_disable = parser.parse_args(["policy", "disable", "VPN-Policy", "Wireguard0"])
    assert args_p_disable.command == "policy"
    assert args_p_disable.policy_action == "disable"
    assert args_p_disable.interface == "Wireguard0"

    args_p_permit = parser.parse_args(["policy", "permit", "VPN-Policy", "Wireguard0"])
    assert args_p_permit.policy_action == "permit"

    args_p_order = parser.parse_args(["policy", "set-interfaces", "VPN-Policy", "Wireguard0", "FastEthernet0/Vlan2"])
    assert args_p_order.command == "policy"
    assert args_p_order.policy_action == "set-interfaces"
    assert args_p_order.policy == "VPN-Policy"
    assert args_p_order.interfaces == ["Wireguard0", "FastEthernet0/Vlan2"]

    # 3. interface wg import
    args_wg = parser.parse_args(["interface", "wg", "import", "sample.conf", "--name", "Wireguard0"])
    assert args_wg.command == "interface"
    assert args_wg.interface_action == "wg"
    assert args_wg.wg_action == "import"
    assert args_wg.config_file == "sample.conf"
    assert args_wg.name == "Wireguard0"

    # 4. ping & traceroute
    args_ping = parser.parse_args(["ping", "1.1.1.1", "-c", "5"])
    assert args_ping.command == "ping"
    assert args_ping.target == "1.1.1.1"
    assert args_ping.count == 5

    # 5. pingcheck
    args_pc = parser.parse_args(["pingcheck", "set", "Wireguard0", "--target", "1.1.1.1", "--profile", "wg-check"])
    assert args_pc.command == "pingcheck"
    assert args_pc.pingcheck_action == "set"
    assert args_pc.interface == "Wireguard0"
    assert args_pc.target == "1.1.1.1"
    assert args_pc.profile == "wg-check"


def test_client_methods_mocked(monkeypatch):
    client = KeeneticClient(host="192.168.1.1", user="admin", password="testpassword")

    posted: list[tuple[str, Any]] = []
    cmded: list[str] = []

    def fake_post(path: str, data: Any):
        posted.append((path, data))
        return {"status": "ok"}

    def fake_cmd(cmd_str: str):
        cmded.append(cmd_str)
        return {"status": "ok", "message": ["84 bytes from 1.1.1.1: icmp_req=1, time=10.0 ms."]}

    def fake_get(path: str):
        if path == "ip/policy":
            return {
                "Policy1": {
                    "description": "Custom Policy",
                    "permit": [{"interface": "Wireguard0", "enabled": True}],
                }
            }
        if path == "show/ip/hotspot":
            return {
                "host": [
                    {
                        "mac": "aa:bb:cc:11:22:33",
                        "ip": "192.168.1.50",
                        "name": "Workstation",
                        "policy": "Policy1",
                    }
                ]
            }
        return {}

    monkeypatch.setattr(client, "post", fake_post)
    monkeypatch.setattr(client, "cmd", fake_cmd)
    monkeypatch.setattr(client, "get", fake_get)

    # Test register_host
    reg_res = client.register_host(
        mac="aa:bb:cc:11:22:33",
        name="Workstation",
        ip="192.168.1.50",
        policy="Policy1",
    )
    assert reg_res["mac"] == "aa:bb:cc:11:22:33"
    assert any("known/host" in p[0] for p in posted)
    assert any("ip hotspot host aa:bb:cc:11:22:33 permit" in c for c in cmded)
    assert any("ip hotspot host aa:bb:cc:11:22:33 policy Policy1" in c for c in cmded)

    # Test policy summary
    p_summary = client.get_policies_summary()
    assert len(p_summary) >= 2
    pol1 = next(p for p in p_summary if p["id"] == "Policy1")
    assert pol1["description"] == "Custom Policy"
    assert pol1["interfaces"] == ["Wireguard0"]
    assert len(pol1["clients"]) == 1
    assert pol1["clients"][0]["name"] == "Workstation"

    # Test policy set interfaces
    client.policy_set_interfaces("Policy1", ["Wireguard0", "FastEthernet0/Vlan2"])
    assert any(p[0] == "ip/policy/Policy1" for p in posted)

    # Test ping
    ping_res = client.ping_host("1.1.1.1")
    assert ping_res["success"] is True
    assert "84 bytes from 1.1.1.1" in ping_res["output"]


def test_policy_list_clients_flag():
    parser = build_parser()
    args_p_list = parser.parse_args(["policy", "list", "-c"])
    assert args_p_list.command == "policy"
    assert args_p_list.policy_action == "list"
    assert args_p_list.clients is True


def test_get_policies_summary_enrichment(monkeypatch):
    client = KeeneticClient(host="192.168.1.1", user="admin", password="testpassword")

    def fake_get(path: str):
        if path == "ip/policy":
            return {
                "Policy1": {
                    "description": "Synthetic VPN Policy",
                    "permit": [
                        {"interface": "Wireguard0", "enabled": True},
                        {"interface": "GigabitEthernet0", "enabled": True},
                        {"interface": "WifiMaster0/WifiStation0", "enabled": False, "no": True},
                    ],
                }
            }
        if path == "show/ip/policy":
            return {
                "Policy1": {
                    "description": "Synthetic VPN Policy",
                    "route4": {
                        "route": [
                            {"destination": "0.0.0.0/0", "interface": "Wireguard0", "rejecting": False},
                            {"destination": "192.168.1.0/24", "interface": "Bridge0", "rejecting": False},
                        ]
                    },
                }
            }
        if path == "show/interface":
            return {
                "GigabitEthernet1": {
                    "global": True,
                    "defaultgw": True,
                    "priority": 60000,
                    "state": "up",
                    "link": "up",
                    "description": "Primary ISP",
                    "address": "198.51.100.2",
                },
                "WifiMaster0/WifiStation0": {
                    "global": True,
                    "defaultgw": False,
                    "priority": 50000,
                    "state": "up",
                    "link": "up",
                    "description": "Backup WISP",
                    "address": "192.168.2.10",
                },
                "Wireguard0": {
                    "global": False,
                    "state": "up",
                    "link": "up",
                    "description": "Synthetic WG Tunnel",
                    "address": "10.0.0.2",
                },
            }
        if path == "show/ip/hotspot":
            return {
                "host": [
                    {
                        "mac": "aa:bb:cc:11:22:33",
                        "ip": "192.168.1.50",
                        "name": "Workstation",
                        "policy": "Policy1",
                    },
                    {
                        "mac": "aa:bb:cc:11:22:44",
                        "ip": "192.168.1.60",
                        "name": "Laptop",
                        "policy": "Main",
                    },
                ]
            }
        return {}

    monkeypatch.setattr(client, "get", fake_get)

    summary = client.get_policies_summary()
    assert len(summary) == 2

    main_pol = summary[0]
    assert main_pol["id"] == "Main"
    assert main_pol["active_gateway"] == "GigabitEthernet1"
    assert main_pol["interfaces"] == ["GigabitEthernet1", "WifiMaster0/WifiStation0"]
    assert main_pol["clients_count"] == 1

    custom_pol = summary[1]
    assert custom_pol["id"] == "Policy1"
    assert custom_pol["active_gateway"] == "Wireguard0"
    assert custom_pol["interfaces"] == ["Wireguard0", "GigabitEthernet0"]
    assert custom_pol["denied_interfaces"] == ["WifiMaster0/WifiStation0"]
    assert custom_pol["clients_count"] == 1
    assert any(d["role"] == "denied" for d in custom_pol["interface_details"])
    assert any(d["active"] is True for d in custom_pol["interface_details"])


def test_cli_wg_and_interfaces_type():
    parser = build_parser()

    # interfaces -t
    args_if_t = parser.parse_args(["interfaces", "-t", "wireguard"])
    assert args_if_t.command == "interfaces"
    assert args_if_t.type == "wireguard"

    # top-level wg
    args_wg = parser.parse_args(["wg"])
    assert args_wg.command == "wg"
    assert args_wg.wg_action is None

    # top-level wg list
    args_wg_l = parser.parse_args(["wg", "list"])
    assert args_wg_l.command == "wg"
    assert args_wg_l.wg_action == "list"

    # interface wg list
    args_if_wg = parser.parse_args(["interface", "wg", "list"])
    assert args_if_wg.command == "interface"
    assert args_if_wg.interface_action == "wg"
    assert args_if_wg.wg_action == "list"


def test_get_interfaces_with_type_filter(monkeypatch):
    client = KeeneticClient(host="192.168.1.1", user="admin", password="testpassword")

    def fake_get(path: str):
        if path == "show/interface":
            return {
                "GigabitEthernet0": {"type": "GigabitEthernet", "state": "up", "link": "up", "address": "198.51.100.1"},
                "Bridge0": {"type": "Bridge", "state": "up", "link": "up", "address": "192.168.1.1"},
                "Wireguard0": {"type": "Wireguard", "state": "up", "link": "up", "address": "10.0.0.1"},
            }
        return {}

    monkeypatch.setattr(client, "get", fake_get)

    all_ifaces = client.get_interfaces()
    assert len(all_ifaces) == 3

    wg_ifaces = client.get_interfaces(type_filter="wireguard")
    assert len(wg_ifaces) == 1
    assert wg_ifaces[0]["name"] == "Wireguard0"

    br_ifaces = client.get_interfaces(type_filter="bridge")
    assert len(br_ifaces) == 1
    assert br_ifaces[0]["name"] == "Bridge0"


def test_get_wireguard_interfaces_enrichment(monkeypatch):
    client = KeeneticClient(host="192.168.1.1", user="admin", password="testpassword")

    def fake_get(path: str):
        if path == "show/interface":
            return {
                "Bridge0": {"type": "Bridge", "state": "up", "link": "up"},
                "Wireguard0": {
                    "type": "Wireguard",
                    "description": "Synthetic AWG Tunnel",
                    "state": "up",
                    "link": "up",
                    "address": "10.0.0.2",
                    "mask": "255.255.255.255",
                    "security-level": "public",
                    "wireguard": {
                        "public-key": "fakekey1=",
                        "listen-port": 51820,
                        "peer": [
                            {
                                "public-key": "fakepeerkey1=",
                                "description": "Synthetic Cloud Peer",
                                "remote-endpoint-address": "198.51.100.5",
                                "remote-port": 51820,
                                "rxbytes": 1048576,
                                "txbytes": 2097152,
                                "last-handshake": 15,
                                "online": True,
                            }
                        ],
                    },
                },
                "Wireguard1": {
                    "type": "Wireguard",
                    "description": "Standard WG Tunnel",
                    "state": "down",
                    "link": "down",
                    "address": "10.0.1.2",
                    "mask": "255.255.255.255",
                    "wireguard": {
                        "public-key": "fakekey2=",
                        "listen-port": 51821,
                        "peer": [],
                    },
                },
            }
        if path == "interface":
            return {
                "Wireguard0": {
                    "wireguard": {
                        "asc": {"jc": 4, "jmin": 50, "jmax": 1000},
                        "peer": [
                            {
                                "key": "fakepeerkey1=",
                                "endpoint": {"address": "vpn.example.com:51820"},
                            }
                        ],
                    }
                }
            }
        return {}

    monkeypatch.setattr(client, "get", fake_get)

    wg_list = client.get_wireguard_interfaces()
    assert len(wg_list) == 2

    awg_entry = wg_list[0]
    assert awg_entry["name"] == "Wireguard0"
    assert awg_entry["is_amnezia"] is True
    assert awg_entry["asc_params"] == {"jc": 4, "jmin": 50, "jmax": 1000}
    assert len(awg_entry["peers"]) == 1
    assert awg_entry["peers"][0]["endpoint"] == "vpn.example.com:51820"
    assert awg_entry["peers"][0]["online"] is True
    assert awg_entry["peers"][0]["last_handshake"] == 15

    std_entry = wg_list[1]
    assert std_entry["name"] == "Wireguard1"
    assert std_entry["is_amnezia"] is False
    assert std_entry["peers"] == []


def test_pingcheck_parser_and_client(monkeypatch):
    parser = build_parser()

    # CLI parsing tests
    args_att = parser.parse_args(["pingcheck", "attach", "Wireguard1", "pool"])
    assert args_att.command == "pingcheck"
    assert args_att.pingcheck_action == "attach"
    assert args_att.interface == "Wireguard1"
    assert args_att.profile == "pool"

    args_det = parser.parse_args(["pingcheck", "detach", "Wireguard1"])
    assert args_det.command == "pingcheck"
    assert args_det.pingcheck_action == "detach"
    assert args_det.interface == "Wireguard1"

    args_prof_set = parser.parse_args([
        "pingcheck", "profile", "set", "viabtc",
        "-t", "btc.viabtc.io",
        "-m", "connect",
        "-p", "443",
        "-i", "3",
        "-f", "3",
    ])
    assert args_prof_set.command == "pingcheck"
    assert args_prof_set.pingcheck_action == "profile"
    assert args_prof_set.profile_action == "set"
    assert args_prof_set.name == "viabtc"
    assert args_prof_set.target == "btc.viabtc.io"
    assert args_prof_set.mode == "connect"
    assert args_prof_set.port == 443
    assert args_prof_set.interval == 3
    assert args_prof_set.fails == 3

    args_prof_del = parser.parse_args(["pingcheck", "profile", "delete", "viabtc"])
    assert args_prof_del.profile_action == "delete"
    assert args_prof_del.name == "viabtc"

    # Client method tests
    client = KeeneticClient(host="192.168.1.1", user="admin", password="testpassword")
    cmded: list[str] = []
    posted: list[tuple[str, Any]] = []

    monkeypatch.setattr(client, "cmd", lambda c: cmded.append(c) or {"status": "ok"})
    monkeypatch.setattr(client, "post", lambda p, d: posted.append((p, d)) or {"status": "ok"})

    # Test profile creation
    res_prof = client.set_pingcheck_profile(
        name="viabtc",
        host="btc.viabtc.io",
        mode="connect",
        port=443,
        interval=3,
        max_fails=3,
    )
    assert res_prof["profile"] == "viabtc"
    assert any("ping-check profile viabtc" in c for c in cmded)
    assert any(p[0] == "ping-check/profile/viabtc" and p[1]["port"] == 443 for p in posted)

    # Test interface attach
    res_att = client.attach_pingcheck("Wireguard1", "viabtc")
    assert res_att["status"] == "attached"
    assert any("interface Wireguard1 ping-check profile viabtc" in c for c in cmded)

    # Test interface detach
    res_det = client.detach_pingcheck("Wireguard1")
    assert res_det["status"] == "detached"
    assert any("interface Wireguard1 no ping-check" in c for c in cmded)

    # Test profile delete
    res_del = client.delete_pingcheck_profile("viabtc")
    assert res_del["status"] == "deleted"
    assert any("no ping-check profile viabtc" in c for c in cmded)


def test_diagnose_failover_unmonitored(monkeypatch):
    client = KeeneticClient(host="192.168.1.1", user="admin", password="testpassword")

    def fake_get(path: str):
        if path == "ip/policy":
            return {
                "Policy1": {
                    "description": "VPN Multi-WAN",
                    "permit": [
                        {"interface": "Wireguard3", "enabled": True},
                        {"interface": "Wireguard1", "enabled": True},
                        {"interface": "GigabitEthernet1", "enabled": True},
                    ],
                }
            }
        if path == "show/ping-check":
            # Only GigabitEthernet1 has pingcheck, Wireguard3 and Wireguard1 lack it!
            return {
                "pingcheck": [
                    {
                        "profile": "isp-check",
                        "interface": {"GigabitEthernet1": {"status": "pass"}},
                    }
                ]
            }
        if path == "show/interface":
            return {
                "Wireguard3": {"type": "Wireguard", "link": "up"},
                "Wireguard1": {"type": "Wireguard", "link": "up"},
                "GigabitEthernet1": {"type": "GigabitEthernet", "link": "up", "global": True},
            }
        return {}

    monkeypatch.setattr(client, "get", fake_get)
    monkeypatch.setattr(client, "get_conntrack", lambda **k: [])
    monkeypatch.setattr(client, "get_log", lambda **k: [])
    monkeypatch.setattr(client, "get_hosts", lambda **k: [])
    monkeypatch.setattr(client, "get_wifi_associations", lambda **k: [])
    monkeypatch.setattr(client, "get_services", lambda **k: [])

    diag = client.diagnose()
    unmonitored_issues = [i for i in diag["issues"] if i["code"] == "POLICY_FAILOVER_UNMONITORED"]
    assert len(unmonitored_issues) == 2

    # Wireguard3 (priority 1 tunnel) is critical
    wg3_issue = next(i for i in unmonitored_issues if "Wireguard3" in i["entities"])
    assert wg3_issue["severity"] == "critical"
    assert "keentool pingcheck attach Wireguard3" in wg3_issue["actionable_fix"]

    # Wireguard1 (priority 2 tunnel) is warning
    wg1_issue = next(i for i in unmonitored_issues if "Wireguard1" in i["entities"])
    assert wg1_issue["severity"] == "warning"
    assert "keentool pingcheck attach Wireguard1" in wg1_issue["actionable_fix"]


