from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class WireguardPeerConfig:
    public_key: str
    endpoint: str | None = None
    allowed_ips: list[str] = field(default_factory=list)
    preshared_key: str | None = None
    persistent_keepalive: int | None = None


@dataclass
class WireguardConfig:
    private_key: str
    address: str | None = None
    listen_port: int | None = None
    dns: list[str] = field(default_factory=list)
    mtu: int | None = None
    peers: list[WireguardPeerConfig] = field(default_factory=list)
    # AmneziaWG obfuscation parameters
    jc: int | None = None
    jmin: int | None = None
    jmax: int | None = None
    s1: int | None = None
    s2: int | None = None
    h1: str | int | None = None
    h2: str | int | None = None
    h3: str | int | None = None
    h4: str | int | None = None
    s3: int | None = None
    s4: int | None = None
    i1: str | None = None
    i2: str | None = None
    i3: str | None = None
    i4: str | None = None
    i5: str | None = None


def parse_wireguard_conf(content: str) -> WireguardConfig:
    """Parse standard WireGuard / AmneziaWG ini-style configuration text."""
    # WireGuard configs allow multiple [Peer] sections, which standard ConfigParser doesn't support by default.
    # We parse section by section line-by-line.
    current_section: str | None = None
    interface_params: dict[str, str] = {}
    peers: list[dict[str, str]] = []
    current_peer: dict[str, str] = {}

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue

        if line.startswith("[") and line.endswith("]"):
            sec_name = line[1:-1].strip().lower()
            if current_section == "peer" and current_peer:
                peers.append(current_peer)
                current_peer = {}
            current_section = sec_name
            continue

        if "=" in line and current_section:
            key, val = line.split("=", 1)
            key = key.strip().lower()
            val = val.strip()

            if current_section == "interface":
                interface_params[key] = val
            elif current_section == "peer":
                # Handle repeated allowedips if separated or split
                if key == "allowedips" and "allowedips" in current_peer:
                    current_peer["allowedips"] += f", {val}"
                else:
                    current_peer[key] = val

    if current_section == "peer" and current_peer:
        peers.append(current_peer)

    priv_key = interface_params.get("privatekey", "")
    if not priv_key:
        raise ValueError("WireGuard config must contain 'PrivateKey' in [Interface] section.")

    address = interface_params.get("address")
    dns_raw = interface_params.get("dns", "")
    dns_list = [d.strip() for d in dns_raw.split(",") if d.strip()] if dns_raw else []

    listen_port = int(interface_params["listenport"]) if "listenport" in interface_params else None
    mtu = int(interface_params["mtu"]) if "mtu" in interface_params else None

    # AmneziaWG parameters
    def _int_opt(name: str) -> int | None:
        if name in interface_params:
            try:
                return int(interface_params[name])
            except ValueError:
                return None
        return None

    def _str_opt(name: str) -> str | None:
        return interface_params.get(name)

    parsed_peers: list[WireguardPeerConfig] = []
    for p in peers:
        pub_key = p.get("publickey", "")
        if not pub_key:
            continue
        ep = p.get("endpoint")
        a_ips_raw = p.get("allowedips", "")
        a_ips = [a.strip() for a in a_ips_raw.split(",") if a.strip()] if a_ips_raw else []
        psk = p.get("presharedkey")
        ka = int(p["persistentkeepalive"]) if "persistentkeepalive" in p else None

        parsed_peers.append(
            WireguardPeerConfig(
                public_key=pub_key,
                endpoint=ep,
                allowed_ips=a_ips,
                preshared_key=psk,
                persistent_keepalive=ka,
            )
        )

    # h1-h4 can be integer or string range like "471800590-471800690"
    def _h_opt(name: str) -> str | int | None:
        if name in interface_params:
            val = interface_params[name]
            try:
                return int(val)
            except ValueError:
                return val
        return None

    return WireguardConfig(
        private_key=priv_key,
        address=address,
        listen_port=listen_port,
        dns=dns_list,
        mtu=mtu,
        peers=parsed_peers,
        jc=_int_opt("jc"),
        jmin=_int_opt("jmin"),
        jmax=_int_opt("jmax"),
        s1=_int_opt("s1"),
        s2=_int_opt("s2"),
        h1=_h_opt("h1"),
        h2=_h_opt("h2"),
        h3=_h_opt("h3"),
        h4=_h_opt("h4"),
        s3=_int_opt("s3"),
        s4=_int_opt("s4"),
        i1=_str_opt("i1"),
        i2=_str_opt("i2"),
        i3=_str_opt("i3"),
        i4=_str_opt("i4"),
        i5=_str_opt("i5"),
    )
