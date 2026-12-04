"""Read applied labels from the task's credential blob and the active LSM policy."""

import re
from functools import cached_property
from itertools import groupby

from volatility3.plugins.linux.volatility_k8s import kernel


class SecurityModules:
    def __init__(self, module):
        self.module = module
        self.contexts = {}

    def symbol(self, name, typename):
        return self.module.object_from_symbol(
            name, object_type=self.module.symbol_table_name + "!" + typename
        )

    def at(self, typename, address):
        if not address:
            raise ValueError("null kernel pointer")
        return self.module.object(typename, offset=int(address), absolute=True)

    def pointer_at(self, address, index):
        if not address or index < 0:
            raise ValueError("invalid pointer array")
        return self.at(
            "pointer", int(address) + index * self.module.get_type("pointer").size
        )

    def string(self, address):
        if not address:
            raise ValueError("null string pointer")
        layer = self.module.context.layers[self.module.layer_name]
        raw = bytearray()
        while len(raw) < 1 << 20:
            pos = int(address) + len(raw)
            size = min(256, layer.page_size - pos % layer.page_size)
            data = layer.read(pos, size)
            prefix, end, _ = data.partition(b"\0")
            raw.extend(prefix)
            if end and raw:
                return raw.decode("utf-8", "surrogateescape")
            if end or len(data) != size:
                break
        raise ValueError("empty or incomplete kernel string")

    @cached_property
    def active(self):
        names = self.string(self.symbol("lsm_names", "pointer"))
        if not re.fullmatch(r"[a-z0-9_-]+(?:,[a-z0-9_-]+)*", names):
            raise ValueError("invalid active LSM list")
        return set(names.split(","))

    def label(self, name, task):
        if name not in self.active:
            return "N/A"
        # Linux security/{apparmor/include/cred.h,selinux/include/objsec.h}:
        # lbs_cred is a boot-assigned byte offset into the shared credential blob.
        aa = name == "apparmor"
        typename = "pointer" if aa else "cred_security_struct"
        if not aa and not self.module.has_type(typename):
            typename = "task_security_struct"
        offset = int(self.symbol(name + "_blob_sizes", "lsm_blob_sizes").lbs_cred)
        total = int(self.symbol("blob_sizes", "lsm_blob_sizes").lbs_cred)
        blob = task.cred.security
        if not blob or not 0 <= offset <= total - self.module.get_type(typename).size:
            raise ValueError("invalid LSM credential slot")
        slot = self.at(typename, int(blob) + offset)
        if aa:
            return self.apparmor(slot)
        sid = int(slot.sid)
        if sid not in self.contexts:
            self.contexts[sid] = self.selinux(sid)
        return self.contexts[sid]

    def apparmor(self, pointer):
        label = self.at("aa_label", pointer)
        # FLAG_STALE and aa_get_newest_label(), Linux security/apparmor/include/label.h.
        if int(label.flags) & 0x800:
            label = self.at("aa_label", label.proxy.label)
            if int(label.flags) & 0x800:
                raise ValueError("unresolved stale AppArmor label")
        n = int(label.size)
        if not 0 < n <= 65536:
            raise ValueError("invalid AppArmor profile vector")
        names = []
        previous_ns = None
        for i in range(n):
            p = self.at("aa_profile", self.pointer_at(label.vec.vol.offset, i))
            name = self.string(p.base.hname)
            if name != "unconfined":
                try:
                    mode = int(p.mode) if p.has_member("mode") else 0
                except kernel.READ_ERRORS:
                    mode = 0
                suffix = {1: "complain", 2: "kill", 3: "unconfined", 4: "user"}.get(
                    mode
                )
                if suffix:
                    name += f" ({suffix})"
            if not p.ns:
                raise ValueError("missing AppArmor policy namespace")
            if int(p.ns.level) and previous_ns != int(p.ns):
                # aa_ns_name() renders namespaces relative to the viewer's root.
                root = self.at("aa_ns", self.symbol("root_ns", "pointer"))
                prefix = self.string(root.base.hname) + "//"
                qualified = self.string(p.ns.base.hname)
                if not qualified.startswith(prefix) or qualified == prefix:
                    raise ValueError("invalid AppArmor namespace name")
                name = f":{qualified[len(prefix) :]}:{name}"
            previous_ns = int(p.ns)
            names.append(name)
        return "//&".join(names)

    def sid_entry(self, table, sid):
        # Linux security/selinux/ss/sidtab.c: initial SIDs have fixed slots;
        # the remaining index is represented in the target ISF's tree fanout.
        if 0 < sid <= len(table.isids):
            slot = table.isids[sid - 1]
            if int(slot.set) != 1:
                raise ValueError("initial SID slot unset")
            return slot.entry
        index = sid - len(table.isids) - 1
        if not 0 <= index < int(table.count):
            raise ValueError("SID outside live table")

        def capacity(kind):
            return self.module.get_type(kind).child_template("entries").vol.count

        fanout = capacity("sidtab_node_inner")
        leaves = capacity("sidtab_node_leaf")
        if fanout < 2 or leaves < 1:
            raise ValueError("invalid SID tree layout")
        node, slot = divmod(index, leaves)
        path = []
        while node:
            node, digit = divmod(node, fanout)
            path.append(digit)
        branch = table.roots[len(path)]
        for digit in reversed(path):
            if not branch.ptr_inner:
                raise ValueError("missing inner SID node")
            branch = branch.ptr_inner.entries[digit]
        if not branch.ptr_leaf:
            raise ValueError("missing SID leaf")
        entry = branch.ptr_leaf.entries[slot]
        if int(entry.sid) != sid:
            raise ValueError("SID entry mismatch")
        return entry

    def selinux(self, sid):
        state = self.symbol("selinux_state", "selinux_state")
        if int(state.initialized) != 1 or not state.policy or not state.policy.sidtab:
            raise ValueError("SELinux policy unavailable")
        entry = self.sid_entry(state.policy.sidtab, sid)
        size = int(entry.context.len)
        if size:
            if not 1 < size <= 1 << 20 or not entry.context.str:
                raise ValueError("invalid unmapped security context extent")
            layer = self.module.context.layers[self.module.layer_name]
            raw = layer.read(int(entry.context.str), size)
            if len(raw) != size or not raw.endswith(b"\0"):
                raise ValueError("incomplete unmapped security context")
            text = raw[:-1].decode()
            if not text.isprintable():
                raise ValueError("invalid unmapped security context")
            return f"{text} (unmapped)"
        # The optional SID-to-string cache is bound to its owning table entry.
        try:
            cache = entry.cache
            if cache and int(cache.parent) == entry.vol.offset:
                size = int(cache.len)
                if 1 < size <= 1 << 20:
                    layer = self.module.context.layers[self.module.layer_name]
                    raw = layer.read(cache.str.vol.offset, size)
                    if (
                        len(raw) == size
                        and raw.endswith(b"\0")
                        and b"\0" not in raw[:-1]
                    ):
                        return raw[:-1].decode("utf-8", "surrogateescape")
        except kernel.READ_ERRORS:
            pass
        return self.policy_context(state.policy.policydb, entry.context)

    def policy_context(self, policy, context):
        # SYM_* and one-based context IDs, Linux security/selinux/ss/policydb.h.
        def name(kind, index):
            if not 0 <= index < int(policy.symtab[kind].nprim):
                raise ValueError("policy name index out of range")
            return self.string(self.pointer_at(policy.sym_val_to_name[kind], index))

        parts = [
            name(kind, int(value) - 1)
            for kind, value in ((4, context.user), (2, context.role), (3, context.type))
        ]
        if int(policy.mls_enabled) not in (0, 1):
            raise ValueError("invalid MLS state")
        if int(policy.mls_enabled):
            levels = []
            for level in context.range.level:
                sens = name(6, int(level.sens) - 1)
                cats = []
                # Linux mls_sid_to_context(): adjacent pairs use a comma;
                # longer contiguous category ranges use a dot.
                for _, group in groupby(
                    enumerate(category_bits(level.cat, int(policy.symtab[7].nprim))),
                    key=lambda pair: pair[1] - pair[0],
                ):
                    bounds = [v for _, v in group]
                    text = name(7, bounds[0])
                    if len(bounds) > 1:
                        text += ("," if len(bounds) == 2 else ".") + name(7, bounds[-1])
                    cats.append(text)
                levels.append(sens + (":" + ",".join(cats) if cats else ""))
            if len(levels) != 2:
                raise ValueError("incomplete MLS range")
            parts.append(levels[0] if levels[0] == levels[1] else "-".join(levels))
        return ":".join(parts)


def category_bits(bitmap, count):
    node = bitmap.node
    end = 0
    while node:
        start = int(node.startbit)
        bits = node.maps.vol.subtype.size * 8
        width = len(node.maps) * bits
        if (
            not width
            or start % width
            or not end <= start < count
            or start >= int(bitmap.highbit)
        ):
            raise ValueError("invalid SELinux category bitmap")
        for i, word in enumerate(node.maps):
            mask = int(word)
            if not 0 <= mask < 1 << bits:
                raise ValueError("invalid SELinux category word")
            while mask:
                bit = mask & -mask
                index = start + i * bits + bit.bit_length() - 1
                if index >= count:
                    raise ValueError("category outside policy")
                yield index
                mask ^= bit
        end = start + width
        node = node.next
    if end != int(bitmap.highbit):
        raise ValueError("incomplete SELinux category bitmap")
