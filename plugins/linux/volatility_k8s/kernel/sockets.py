"""Read the socket attached to an already-enumerated file descriptor."""

from ipaddress import IPv4Address, IPv6Address

from volatility3.framework import objects
from volatility3.framework.constants import linux
from volatility3.plugins.linux.volatility_k8s import kernel


def read_socket(context, vmlinux, descriptor):
    result = dict.fromkeys(
        (
            "socket_address",
            "sock_address",
            "netns_address",
            "netns_inum",
            "bound_ifindex",
            "family",
            "protocol",
            "protocol_number",
            "state",
            "local_address",
            "local_port",
            "remote_address",
            "remote_port",
            "peer_sock_address",
        )
    )
    issues = result["issues"] = {}
    layer = context.layers[vmlinux.layer_name]

    def observe(field, read):
        try:
            result[field] = read()
        except (*kernel.READ_ERRORS, TypeError) as exc:
            issues[field] = kernel.failure_reason(exc)
        return result[field]

    def address(value):
        return int(value) & layer.address_mask

    def bytes_at(member, size):
        return layer.read(address(member.vol.offset), size)

    file = descriptor.file
    try:
        socket_address = address(file.private_data)
        if not socket_address:
            raise ValueError("file.private_data is null")
        socket = vmlinux.object("socket", offset=socket_address, absolute=True)
        # Linux sock_alloc_file() sets both links. Require the reciprocal link
        # before attributing any fields to this FD, as in rrudrok host_access.rs.
        file_address = address(
            file if isinstance(file, objects.Pointer) else file.vol.offset
        )
        if address(socket.file) != file_address:
            raise ValueError("socket.file does not point back to the descriptor's file")
    except (*kernel.READ_ERRORS, TypeError) as exc:
        issues["socket_address"] = kernel.failure_reason(exc)
        return result
    result["socket_address"] = socket_address

    def generic_state():
        state = int(socket.state)
        if 0 <= state < len(linux.SOCKET_STATES):
            return linux.SOCKET_STATES[state]
        raise ValueError(f"unknown socket state {state}")

    def sock_pointer():
        value = address(socket.sk)
        if not value:
            raise ValueError("socket.sk is null")
        return value

    sock_address = observe("sock_address", sock_pointer)
    if sock_address is None:
        observe("state", generic_state)
        return result
    try:
        sock = vmlinux.object("sock", offset=sock_address, absolute=True)
    except (*kernel.READ_ERRORS, TypeError) as exc:
        issues["sock_address"] = kernel.failure_reason(exc)
        observe("state", generic_state)
        return result

    try:
        backlink = address(sock.sk_socket)
        if not backlink:
            raise ValueError("sock.sk_socket is null")
    except (*kernel.READ_ERRORS, TypeError) as exc:
        issues["sock_backlink"] = kernel.failure_reason(exc)
    else:
        if backlink != socket_address:
            result["sock_address"] = None
            issues["sock_address"] = (
                f"sock.sk_socket points to {backlink:#x}, expected {socket_address:#x}"
            )
            observe("state", generic_state)
            return result

    protocol = observe("protocol_number", lambda: int(sock.sk_protocol))
    try:
        common = sock.__sk_common
    except (*kernel.READ_ERRORS, TypeError) as exc:
        issues["family"] = kernel.failure_reason(exc)
        observe("state", generic_state)
        return result

    def net_pointer():
        wrapper = common.skc_net
        value = address(
            wrapper if isinstance(wrapper, objects.Pointer) else wrapper.net
        )
        if not value:
            raise ValueError("socket network namespace pointer is null")
        return value

    netns = observe("netns_address", net_pointer)
    if netns is not None:
        observe(
            "netns_inum",
            lambda: int(vmlinux.object("net", offset=netns, absolute=True).get_inode()),
        )

    def family_name():
        family = int(common.skc_family)
        return (
            linux.SOCK_FAMILY[family]
            if 0 <= family < len(linux.SOCK_FAMILY)
            else f"AF#{family}"
        )

    family = observe("family", family_name)
    if family in ("AF_INET", "AF_INET6"):

        def bound_interface():
            ifindex = int(common.skc_bound_dev_if)
            return ifindex if ifindex > 0 else None

        observe("bound_ifindex", bound_interface)
        if protocol is not None:
            name = linux.IP_PROTOCOLS.get(protocol, f"IP#{protocol}")
            if family == "AF_INET6":
                name = linux.IPV6_PROTOCOLS.get(protocol, name)
            result["protocol"] = name

        # The ISF distinguishes host-order skc_num from network-order skc_dport
        # and addresses. Read the latter as bytes, independently of analyzer host
        # endianness and without turning a missing dump page into wildcard zeros.
        observe("local_port", lambda: int(common.skc_num))
        observe(
            "remote_port", lambda: int.from_bytes(bytes_at(common.skc_dport, 2), "big")
        )
        if family == "AF_INET":
            observe(
                "local_address",
                lambda: str(IPv4Address(bytes_at(common.skc_rcv_saddr, 4))),
            )
            observe(
                "remote_address",
                lambda: str(IPv4Address(bytes_at(common.skc_daddr, 4))),
            )
        else:
            observe(
                "local_address",
                lambda: str(IPv6Address(bytes_at(common.skc_v6_rcv_saddr, 16))),
            )
            observe(
                "remote_address",
                lambda: str(IPv6Address(bytes_at(common.skc_v6_daddr, 16))),
            )
    elif family == "AF_UNIX":
        result["local_address_kind"] = result["remote_address_kind"] = None

        def unix_name(unix_socket, kind_field):
            addr = unix_socket.addr
            if not addr:
                return None
            # Volatility 3 v2.28.2 unix_sock.get_name() casts addr.name to
            # sockaddr_un. Use the stored length to read only the name bytes
            # and preserve abstract names, which begin with a NUL byte.
            sockaddr = addr.name.cast("sockaddr_un")
            path = sockaddr.sun_path
            length = int(addr.len) - (path.vol.offset - sockaddr.vol.offset)
            capacity = path.vol.count
            # Linux may append a terminator to a full-length filesystem path.
            if not 0 < length <= capacity + 1:
                raise ValueError(f"invalid UNIX socket name length {length}")
            raw = bytes_at(path, length)
            if raw.startswith(b"\0"):
                if length > capacity:
                    raise ValueError(
                        f"invalid abstract UNIX socket name length {length}"
                    )
                result[kind_field] = "abstract"
                return "@" + raw[1:].decode("utf-8", "surrogateescape")
            name, terminator, _ = raw.partition(b"\0")
            if not terminator:
                raise ValueError("UNIX socket path has no NUL terminator")
            result[kind_field] = "filesystem"
            return name.decode("utf-8", "surrogateescape")

        try:
            unix_socket = vmlinux.object(
                "unix_sock", offset=sock_address, absolute=True
            )
        except (*kernel.READ_ERRORS, TypeError) as exc:
            issues["local_address"] = issues["peer_sock_address"] = (
                kernel.failure_reason(exc)
            )
        else:
            observe(
                "local_address", lambda: unix_name(unix_socket, "local_address_kind")
            )
            peer = observe(
                "peer_sock_address", lambda: address(unix_socket.peer) or None
            )
            if peer is not None:
                observe(
                    "remote_address",
                    lambda: unix_name(
                        vmlinux.object("unix_sock", offset=peer, absolute=True),
                        "remote_address_kind",
                    ),
                )

    def state_name():
        if family in ("AF_INET", "AF_INET6") and protocol in (17, 136):
            # Linux datagram connect/disconnect stores TCP_ESTABLISHED/CLOSE.
            state = int(common.skc_state)
            names = {1: "ESTABLISHED", 7: "UNCONNECTED"}
            if state in names:
                return names[state]
            raise ValueError(f"unknown datagram state {state}")
        if (family in ("AF_INET", "AF_INET6") and protocol in (6, 262)) or (
            family == "AF_UNIX" and linux.SOCK_TYPES.get(int(socket.type)) == "STREAM"
        ):
            state = int(common.skc_state)
            if 0 < state < len(linux.TCP_STATES):
                return linux.TCP_STATES[state]
            raise ValueError(f"unknown stream state {state}")
        return generic_state()

    observe("state", state_name)
    return result
