"""Read resolver settings and DNS-related directives from resident files."""

import ipaddress
import re
import shlex

POLICIES = {"ClusterFirst", "ClusterFirstWithHostNet", "Default", "None"}
REVERSE_ZONES = {"in-addr.arpa", "ip6.arpa"}
DIRECTIVES = {"bind", "cache", "forward", "import", "kubernetes"}
# Go flag declarations in CoreDNS coremain/run.go and NodeLocal DNSCache
# cmd/node-cache/main.go. A bare BoolVar does not consume the next token.
SWITCHES = {
    "plugins",
    "quiet",
    "version",
    "setupinterface",
    "setupiptables",
    "skipteardown",
    "reloadwithsignal",
    "tls-enabled",
}
OPTIONS = {
    "conf",
    "pidfile",
    "log-format",
    "dns.port",
    "p",
    "localip",
    "interfacename",
    "syncinterval",
    "metrics-listen-address",
    "prometheus-listen-address",
    "basecorefile",
    "corefile",
    "kubednscm",
    "upstreamsvc",
    "health-port",
    "tls-cert-file",
    "tls-private-key-file",
    "tls-client-auth-type",
    "tls-client-ca-file",
    "tls-min-version",
}


def corefile_argument(args):
    configured = None
    args = iter(args)
    for arg in args:
        if arg in ("--", "-") or not arg.startswith("-"):
            break
        name, equals, value = arg.removeprefix("-").removeprefix("-").partition("=")
        if name in SWITCHES:
            continue
        if name not in OPTIONS:
            return ""
        if not equals:
            value = next(args, None)
            if value is None:
                return ""
        if name == "conf":
            configured = value or None
    return configured


def address(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def domain(value):
    name = value.lower().rstrip(".")
    if (
        not name
        or len(name) > 253
        or not all(
            re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label)
            for label in name.split(".")
        )
    ):
        return None
    return name


def resolver(raw):
    """Keep the effective search directive and the ordered nameservers."""
    result = {"nameservers": [], "searches": [], "options": []}
    for line in raw.decode().splitlines():
        directive, *values = line.split("#", 1)[0].split(";", 1)[0].split() or [""]
        if directive == "nameserver" and len(values) == 1:
            if ip := address(values[0]):
                result["nameservers"].append(ip)
        elif directive in ("search", "domain"):
            result["searches"] = (
                [item for item in values[:1] if domain(item)]
                if directive == "domain"
                else [item for item in values if domain(item)]
            )
        elif directive == "options":
            result["options"].extend(values)
    return result if any(result.values()) else None


def zone(token):
    name = token.split("://", 1)[-1].partition(":")[0]
    if "__PILLAR__" in name:
        return None
    if name == ".":
        return name
    return domain(name)


def server_block(zones, directives, unresolved_import):
    kubernetes = next((d[1:] for d in directives if d[0] == "kubernetes"), None)
    configured = kubernetes or zones if kubernetes is not None else ()
    domains = tuple(
        dict.fromkeys(
            v
            for val in configured
            if (v := zone(val)) and v not in REVERSE_ZONES and v != "."
        )
    )
    cache = any(d[0] == "cache" for d in directives)
    if not cache and (unresolved_import or any(d[0] == "import" for d in directives)):
        cache = None
    return {
        "zones": zones,
        "domains": domains,
        "cache": cache,
        "directives": directives,
    }


def corefile(raw):
    """Read server blocks and retain their DNS directives, including nested options."""
    blocks, stack = [], []
    global_import = False
    for line in raw.decode().splitlines():
        tokens = shlex.split(line, comments=True)
        if not tokens:
            continue
        if tokens == ["}"] and stack:
            stack.pop()
            continue
        opens = tokens[-1] == "{"
        if opens:
            tokens.pop()
            if not tokens:
                return ()
        if "{" in tokens or "}" in tokens:
            return ()
        if not stack:
            if opens:
                stack.append(tokens[0])
                blocks.append((tuple(tokens), []))
            elif tokens[0] == "import":
                global_import = True
            else:
                return ()
            continue
        parent = stack[1:]
        if (not parent and tokens[0] in DIRECTIVES) or (
            parent and parent[0] in DIRECTIVES
        ):
            blocks[-1][1].append((*parent, *tokens))
        if opens:
            stack.append(tokens[0])
    if stack:
        return ()
    return tuple(
        server_block(zones, tuple(directives), global_import)
        for zones, directives in blocks
        if all(zone(z) for z in zones)
    )
