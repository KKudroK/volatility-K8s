"""Read shared FD arrays once and resolve paths for every file holder."""

import stat
from collections import defaultdict
from itertools import chain
from dataclasses import dataclass, field
from typing import NamedTuple, Optional

from volatility3.framework import objects
from volatility3.framework.objects import utility
from volatility3.framework.symbols import linux
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.kernel import dentry_name


@dataclass
class Descriptor:
    number: int
    file: object
    path: str
    inode: object
    mode: int
    error: str
    path_error: str = ""

    @property
    def item(self):
        if stat.S_ISSOCK(self.mode):
            return "socket_connections"
        if stat.S_ISREG(self.mode):
            return "storage_access"
        return "process_lineage"


@dataclass
class _FDArray:
    slots: object
    entries: list = field(default_factory=list)
    unreadable: list = field(default_factory=list)
    scanned: int = 0

    def entries_for(self, count, bitmap_layer=None, bitmap=0):
        # An inconsistent header can expose a longer range of the same array.
        # Extend only its unread tail and preserve the range of each holder.
        if self.scanned < count:
            self.slots.count = count
            numbers = range(self.scanned, count)
            if bitmap:
                size = (count + 7) // 8
                try:
                    if bitmap + size - 1 <= bitmap_layer.address_mask:
                        bits = bitmap_layer.read(bitmap, size)
                        if len(bits) == size:
                            numbers = bitmap_slots(bits, self.scanned, count)
                except kernel.READ_ERRORS:
                    pass
            for number in numbers:
                try:
                    ptr = self.slots[number]
                    if ptr:
                        self.entries.append((number, ptr))
                except kernel.READ_ERRORS as exc:
                    if self.unreadable and self.unreadable[-1][1] == number:
                        start, _, reason = self.unreadable[-1]
                        self.unreadable[-1] = (start, number + 1, reason)
                    else:
                        self.unreadable.append(
                            (number, number + 1, kernel.failure_reason(exc))
                        )
            self.scanned = count

        for number, ptr in self.entries:
            if number >= count:
                break
            yield number, ptr
        if missing := [
            f"FD slots [{start}, {min(end, count)}): {reason}"
            for start, end, reason in self.unreadable
            if start < count
        ]:
            raise ValueError("; ".join(missing))


def bitmap_slots(bits, start, stop):
    for index in range(start // 8, len(bits)):
        word = bits[index]
        while word:
            bit = word & -word
            number = index * 8 + bit.bit_length() - 1
            if start <= number < stop:
                yield number
            word ^= bit


def files_for_task(context, table, task, fd_cache):
    files = task.files
    if not files:
        return
    # Volatility 3 v2.28.2 framework/symbols/linux/__init__.py,
    # LinuxUtilities.files_descriptors_for_process filters readable file pointers
    # and resolves paths in the same walk. Cache raw slots so an unreadable
    # file still has a holder, and resolve paths separately for each holder.
    fd_table = files.fdt if files.has_member("fdt") else files
    if not fd_table:
        raise ValueError("null fdtable address")
    count = int(fd_table.max_fds)
    if count <= 0:
        raise ValueError("invalid files_struct maximum FD count")
    fd = fd_table.fd
    address = int(fd)
    if address <= 0:
        raise ValueError("null FD array address")
    layer, slot_type = fd.vol.native_layer_name, fd.vol.subtype
    if address + count * slot_type.size - 1 > context.layers[layer].address_mask:
        raise ValueError("FD array exceeds layer address space")
    maximum = count
    count = min(count, 500000)
    bitmap = 0
    try:
        if count > 256 and fd_table.has_member("open_fds"):
            candidate = int(fd_table.open_fds)
            if candidate > 0 and candidate % slot_type.size == 0:
                bitmap = candidate & context.layers[layer].address_mask
    except kernel.READ_ERRORS:
        pass
    key = (layer, address, bitmap)
    if key not in fd_cache:
        fd_cache[key] = _FDArray(
            context.object(
                table + "!array", layer, address, count=count, subtype=slot_type
            )
        )
    warning = f"FD scan capped at {count} of {maximum} slots" if count < maximum else ""
    try:
        yield from fd_cache[key].entries_for(count, context.layers[layer], bitmap)
    except ValueError as exc:
        if warning:
            raise ValueError(f"{exc}; {warning}") from exc
        raise
    if warning:
        raise ValueError(warning)


def file_path(task, file_ptr):
    # Adapted from Volatility 3 v2.28.2 framework/symbols/linux/__init__.py,
    # LinuxUtilities.path_for_file(files_only=True) and do_get_path(). A
    # damaged parent chain can revisit the same dentry on the same mount.
    original = dentry = file_ptr.get_dentry()
    root = task.fs.get_root_dentry()
    root_mnt = task.fs.get_root_mnt()
    mnt = file_ptr.get_vfsmnt()
    if not (
        dentry and root and root.is_readable() and root_mnt and root_mnt.is_readable()
    ):
        raise ValueError("File path did not reach task root")
    if isinstance(mnt, objects.Pointer) and not (mnt and mnt.is_readable()):
        raise ValueError("File path did not reach task root")

    inode = dentry.d_inode
    detached_root = False
    parts, seen = [], set()
    smeared = False
    while (
        dentry
        and dentry.is_readable()
        and (dentry != root or not mnt.is_equal(root_mnt))
    ):
        mount_address = int(mnt) if isinstance(mnt, objects.Pointer) else mnt.vol.offset
        pair = (mount_address, int(dentry))
        if pair in seen:
            raise ValueError(
                f"Cycle in file path at mount {mount_address:#x}, dentry {int(dentry):#x}"
            )
        if len(seen) >= 4096:
            raise ValueError("File path exceeded depth limit")
        seen.add(pair)
        mount_root = mnt.get_mnt_root()
        if dentry == mount_root or dentry.is_root():
            if dentry != mount_root:
                break
            if not mnt.has_parent():
                detached_root = original == mount_root
                break
            dentry = mnt.get_dentry_parent()
            mnt = mnt.get_vfsmnt_parent()
            continue
        try:
            name = dentry_name(dentry)
        except kernel.READ_ERRORS:
            name = ""
        smeared |= not name
        parts.append(name.strip("/"))
        dentry = dentry.d_parent

    reached_root = bool(dentry and dentry == root and mnt.is_equal(root_mnt))
    if not reached_root:
        return pseudo_path(original, inode, detached_root)
    path = "/" + "/".join(reversed(parts))
    if smeared:
        return f"{linux.LinuxUtilities.smear} {path}"
    if inode and inode.is_readable() and inode.is_valid() and inode.i_nlink == 0:
        return f" {path} {linux.LinuxUtilities.deleted}"
    return path


def pseudo_path(dentry, inode, detached_root):
    try:
        name = dentry_name(dentry)
    except kernel.READ_ERRORS:
        name = ""
    try:
        fs_type = utility.pointer_to_string(dentry.d_sb.s_type.name, 64)
    except kernel.READ_ERRORS:
        fs_type = ""
    try:
        valid = inode and inode.is_readable() and inode.is_valid()
        ino = int(inode.i_ino) if valid else 0
        deleted = valid and inode.i_nlink == 0
    except kernel.READ_ERRORS:
        ino, deleted = 0, False
    prefixes = {
        "pipefs": "pipe",
        "sockfs": "socket",
        "anon_inodefs": "anon_inode",
        "nsfs": "ns",
        "bdev": "bdev",
        "mqueue": "mqueue",
        "hugetlbfs": "hugetlb",
        "eventpollfs": "eventpoll",
    }
    if name.startswith("memfd:") or (
        name.startswith(("pipe:", "socket:", "anon_inode:")) and not name.endswith(":")
    ):
        path = name
    elif fs_type == "anon_inodefs" and name.startswith("[") and name.endswith("]"):
        path = "anon_inode:" + name
    elif fs_type in prefixes and ino > 0:
        path = f"{prefixes[fs_type]}:[{ino}]"
    elif (fs_type in prefixes or detached_root) and name and "/" not in name:
        path = f"detached:{name}"
    else:
        raise ValueError("File path did not reach task root")
    return f"{path} {linux.LinuxUtilities.deleted}" if deleted else path


def descriptors(context, table, task, fd_cache):
    for number, file_ptr in files_for_task(context, table, task, fd_cache):
        path_error = ""
        try:
            path = file_path(task, file_ptr)
        except (*kernel.READ_ERRORS, RecursionError) as exc:
            path, path_error = "", kernel.failure_reason(exc)
        inode = None
        try:
            inode = file_ptr.get_inode()
            if inode is None:
                raise ValueError("file inode is unreadable")
            mode = int(inode.i_mode)
            error = ""
        except kernel.READ_ERRORS as exc:
            mode, error = 0, kernel.failure_reason(exc)
        yield Descriptor(number, file_ptr, path, inode, mode, error, path_error)


class TaskFiles(NamedTuple):
    entries: list
    error: Optional[str]


def collect(context, table, task, fd_cache=None):
    entries = []
    try:
        entries.extend(
            descriptors(context, table, task, {} if fd_cache is None else fd_cache)
        )
    except kernel.READ_ERRORS as exc:
        return TaskFiles(entries, kernel.failure_reason(exc))
    return TaskFiles(entries, None)


def byte_spans(blocks):
    """Combine overlapping or adjacent observations, counting each offset once."""
    spans = []
    for start, data in blocks:
        end = start + len(data)
        if spans and start <= spans[-1][1]:
            spans[-1] = (spans[-1][0], max(end, spans[-1][1]))
        else:
            spans.append((start, end))
    return tuple(spans)


@dataclass(frozen=True)
class CachedContent:
    size: int
    ranges: tuple  # Bytes supported as file contents; also used by metadata readers.
    issues: tuple
    unverified: tuple = ()  # Physically observed bytes without confirmed validity.

    @property
    def spans(self):
        return byte_spans(self.ranges)

    @property
    def missing(self):
        gaps = []
        offset = 0
        observed = (
            byte_spans(sorted(chain(self.ranges, self.unverified)))
            if self.unverified
            else self.spans
        )
        for start, end in observed:
            if offset < start:
                gaps.append((offset, start))
            offset = end
        if offset < self.size:
            gaps.append((offset, self.size))
        return tuple(gaps)

    def complete_bytes(self):
        if self.unverified or self.missing:
            return None
        return b"".join(data for _, data in self.ranges)


def page_flag(page, name):
    """Read a page flag using the ISF's bit number and flag-word layout."""
    try:
        bit = page.pageflags_enum.get(name)
        if bit is None or not 0 <= bit < 64:
            return None
        flags = page.flags
        return bool(int(getattr(flags, "f", flags)) & (1 << bit))
    except (*kernel.READ_ERRORS, TypeError):
        return None


def xarray_entries(tree, root, limit, issues):
    """Yield (head pointer, file-page index, represented page count)."""
    # Volatility 3 v2.28.2 framework/symbols/linux/__init__.py XArray supplies
    # ISF geometry. Linux include/linux/xarray.h distinguishes node pointers,
    # sibling markers and other internal entries before removing their tags.
    visited = set()

    def walk(entry, base, expected_shift=None, parent=0, parent_slot=0):
        if not entry or entry & 1:
            return
        if not tree.node_is_internal(entry):
            yield entry, base, 1  # direct xa_head
            return
        if entry <= 4096:  # xa_is_node() threshold, independent of PAGE_SIZE
            return
        address = tree.untag_node(entry)
        if address % tree.pointer_size or address in visited:
            issues.add(f"invalid or repeated XArray node at {address:#x}")
            return
        node = tree.nodep_to_node(address)
        if int(node.parent) != parent or (parent and int(node.offset) != parent_slot):
            issues.add(f"mismatched XArray node parent or slot at {address:#x}")
            return
        shift = int(node.shift)
        if (
            not 0 <= shift < tree.pointer_size * 8
            or shift % tree.CHUNK_SHIFT
            or (expected_shift is not None and shift != expected_shift)
        ):
            issues.add(f"invalid XArray node shift at {address:#x}")
            return
        slots = node.slots
        if len(slots) != tree.CHUNK_SIZE:
            raise ValueError("invalid XArray slots geometry")
        visited.add(address)
        entries = []
        for slot in range(tree.CHUNK_SIZE):
            try:
                entries.append(int(slots[slot]))
            except kernel.READ_ERRORS as exc:
                issues.add(kernel.failure_reason(exc))
                entries.append(0)

        for slot, child in enumerate(entries):
            index = base + (slot << shift)
            if index >= limit:
                break
            if not child or child & 1:
                continue
            if tree.node_is_internal(child):
                if child > 4096:
                    try:
                        yield from walk(
                            child, index, shift - tree.CHUNK_SHIFT, address, slot
                        )
                    except kernel.READ_ERRORS as exc:
                        issues.add(kernel.failure_reason(exc))
                continue
            # Multi-index entries occupy 2**shift indices per slot. Subsequent
            # siblings encode the index of their primary slot, not a page VA.
            end = slot + 1
            while end < len(entries) and entries[end] == (slot << 2 | 2):
                end += 1
            yield child, index, (end - slot) << shift

    if not tree.CHUNK_SHIFT:
        raise ValueError("invalid XArray fanout")
    yield from walk(int(root.xa_head), 0)


def radix_entries(tree, root, limit, issues):
    # Volatility 3 v2.28.2 framework/symbols/linux/__init__.py RadixTree supplies
    # the ISF geometry, tags and node heights. Keep the slot index that its
    # IDStorage.get_entries drops, using the path as in Linux lib/radix-tree.c.
    seen = set()

    def walk(address, base, expected_height=None, parent=0, parent_slot=0):
        try:
            if address % tree.pointer_size or address in seen:
                raise ValueError(f"invalid or repeated radix-tree node at {address:#x}")
            height = int(tree.get_node_height(address))
            if not 0 < height <= tree.RADIX_TREE_MAX_PATH or (
                expected_height is not None and height != expected_height
            ):
                raise ValueError(f"invalid radix-tree height at {address:#x}")
            shift = (height - 1) * tree.CHUNK_SHIFT
            node = tree.nodep_to_node(address)
            parent_address = getattr(node, "parent", None)
            offset = getattr(node, "offset", None)
            if offset is None and hasattr(node, "path"):
                offset = int(node.path) >> tree.RADIX_TREE_HEIGHT_SHIFT
            if (parent_address is not None and int(parent_address) != parent) or (
                parent and offset is not None and int(offset) != parent_slot
            ):
                raise ValueError(
                    f"mismatched radix-tree node parent or slot at {address:#x}"
                )
            slots = node.slots
            if (
                int(getattr(node, "shift", shift)) != shift
                or len(slots) != tree.CHUNK_SIZE
            ):
                raise ValueError(f"invalid radix-tree geometry at {address:#x}")
            # Old height-only layouts lack a slot backlink. Recheck their
            # leaves by index on each path so a bad alias cannot hide a page.
            if parent_address is not None and (not parent or offset is not None):
                seen.add(address)
        except kernel.READ_ERRORS as exc:
            issues.add(kernel.failure_reason(exc))
            return

        for slot in range(tree.CHUNK_SIZE):
            index = base + (slot << shift)
            if index >= limit:
                break
            try:
                entry = int(slots[slot])
            except kernel.READ_ERRORS as exc:
                issues.add(kernel.failure_reason(exc))
                continue
            if not entry:
                continue
            tag = entry & tree.RADIX_TREE_ENTRY_MASK
            if height == 1:
                if not tag:
                    yield entry, index, None
            elif tag in (0, tree.tag_internal_value):
                # Early kernels use untagged pointers between internal nodes.
                yield from walk(
                    tree.untag_node(entry), index, height - 1, address, slot
                )

    head = tree.get_head_node(root)
    if not head:
        return
    entry = int(head)
    tag = entry & tree.RADIX_TREE_ENTRY_MASK
    if tag == tree.tag_internal_value:
        yield from walk(tree.untag_node(entry), 0)
    elif not tag:
        yield entry, 0, None


def radix_compound_order(tree, head):
    # Linux v4.18 include/linux/mm.h compound_order(): PageHead gates the
    # order stored in the first tail's struct page, regardless of file slot.
    if page_flag(head, "PG_head") is not True:
        raise ValueError(f"PG_head not confirmed at {head.vol.offset:#x}")
    first_tail = tree.vmlinux.object(
        "page", offset=head.vol.offset + head.vol.size, absolute=True
    )
    layer = tree.vmlinux_layer
    mask = layer.address_mask
    if int(first_tail.compound_head) & mask != (head.vol.offset & mask) + 1:
        raise ValueError(
            f"compound_order tail does not refer to head at {head.vol.offset:#x}"
        )
    raw_order = getattr(first_tail, "compound_order", None)
    order = 0 if raw_order is None else int(raw_order)
    if not 0 < order < tree.RADIX_TREE_INDEX_BITS:
        raise ValueError(
            f"invalid or unavailable compound_order at {first_tail.vol.offset:#x}"
        )
    # Volatility 3 v2.28.2 framework/layers/intel.py uses _maxphyaddr
    # for the physical address width of the selected translation layer.
    physical_bits = getattr(layer, "_maxphyaddr", None)
    if physical_bits is None or not 0 < physical_bits <= 64:
        raise ValueError("physical address width unavailable for compound_order")
    start = head.to_paddr()
    allocation_size = layer.page_size << order
    if start < 0 or start + allocation_size > (1 << physical_bits):
        raise ValueError(
            f"compound_order {order} at {head.vol.offset:#x} exceeds "
            f"the {physical_bits}-bit physical address range"
        )
    if start % allocation_size:
        raise ValueError(
            f"compound_order {order} at {head.vol.offset:#x} has misaligned "
            f"physical start {start:#x} for allocation size {allocation_size:#x}"
        )
    return order


def cache_pages(inode, page_count, issues):
    """Yield the file index, page, and the head and index supplying page flags."""
    # Volatility 3 v2.28.2 PageCache.get_cached_pages raises at the first bad
    # candidate. Isolate validation per entry and retain later file offsets.
    mapping = inode.i_mapping
    if not mapping or not mapping.is_readable() or not mapping.nrpages:
        return
    context = inode._context
    module = linux.LinuxUtilities.get_module_from_volobj_type(context, inode)
    root = mapping.i_pages  # The Volatility extension also resolves older page_tree.
    if root.has_member("xa_head"):
        tree = linux.XArray(context, module.name)
        entries = xarray_entries(tree, root, page_count, issues)
    else:
        # Older radix trees use different tags and height/path encodings.
        tree = linux.RadixTree(context, module.name)
        entries = radix_entries(tree, root, page_count, issues)
    layer = tree.vmlinux_layer
    previous_head = None
    compound_order = None
    for address, index, span in entries:
        try:
            if not layer.is_valid(address):
                raise ValueError(f"unreadable cached page at {address:#x}")
            page = module.object("page", offset=address, absolute=True)
            head_link = (
                int(page.compound_head) & layer.address_mask
                if span is None and page.has_member("compound_head")
                else 0
            )
            # The mapping/index union of a classic tail is not head metadata.
            if not head_link & 1 and (not page.is_valid() or page.mapping != mapping):
                raise ValueError(f"invalid cached page or mapping at {address:#x}")
            if (
                span is not None
                and page.has_member("compound_head")
                and int(page.compound_head) & 1
            ):
                raise ValueError(f"cache entry points to a folio tail at {address:#x}")
            # The upstream Intel page.to_paddr() floors this division. Reject
            # interior struct page pointers before trusting the physical bytes.
            relative = (address & layer.address_mask) - (
                int(page._intel_vmemmap_start) & layer.address_mask
            )
            if relative < 0 or relative % page.vol.size:
                raise ValueError(f"unaligned cached page at {address:#x}")
            if head_link & 1:
                # Linux v4.18 mm/shmem.c inserts each compound page in its
                # own radix slot.
                if previous_head is None:
                    raise ValueError(
                        f"cache entry points to an unlinked tail at {address:#x}"
                    )
                head_address, head_index, head = previous_head
                base = head_address & layer.address_mask
                delta = index - head_index
                if (
                    head_link != base + 1
                    or delta <= 0
                    or (address & layer.address_mask) != base + delta * head.vol.size
                ):
                    raise ValueError(
                        f"radix-tree tail does not match file slot {index} at {address:#x}"
                    )
                if compound_order is None:
                    compound_order = radix_compound_order(tree, head)
                if delta >= 1 << compound_order:
                    raise ValueError(
                        f"radix-tree tail at file slot {index} exceeds "
                        f"compound_order {compound_order} of head at {head_address:#x}"
                    )
                yield index, page, head_index, head
                continue
            field = "index" if page.has_member("index") else "__folio_index"
            file_index = int(page.member(field))
            if span is None and index != file_index:
                raise ValueError(
                    f"radix-tree/page index mismatch at {address:#x}: "
                    f"slot index {index}, page index {file_index}"
                )
            if not 0 <= file_index < page_count:
                continue
            if span is None:
                previous_head = (address, file_index, page)
                compound_order = None
                yield file_index, page, file_index, page
                continue
            # Linux v5.10 mm/shmem.c stores one head in successive slots.
            # Accept a later slot only after its canonical head was observed.
            if index == file_index:
                previous_head = (address, file_index, page)
            elif (
                index < file_index
                or previous_head is None
                or previous_head[:2] != (address, file_index)
            ):
                raise ValueError(f"XArray/page index mismatch at {address:#x}")
            first = index - file_index
            end = first + span
            if end > mapping.nrpages:
                issues.add(
                    f"XArray folio span exceeds mapping.nrpages at index {index}"
                )
                end = 1
            count = min(end, page_count - file_index)
            for delta, part in xarray_folio_parts(inode, page, first, count, issues):
                yield file_index + delta, part, file_index, page
        except kernel.READ_ERRORS as exc:
            issues.add(kernel.failure_reason(exc))


def xarray_folio_parts(inode, head, first, stop, issues):
    if first == 0 and stop > 0:
        yield 0, head
    if not head.has_member("compound_head"):
        if stop > max(1, first):
            issues.add(f"missing compound_head for folio tails at {head.vol.offset:#x}")
        return
    layer = inode._context.layers[inode.vol.layer_name]
    for delta in range(max(1, first), stop):
        try:
            tail = inode._context.object(
                head.vol.type_name,
                layer_name=head.vol.layer_name,
                offset=head.vol.offset + delta * head.vol.size,
            )
            if (
                int(tail.compound_head) & layer.address_mask
                == (head.vol.offset & layer.address_mask) + 1
            ):
                yield delta, tail
            else:
                issues.add(
                    f"folio tail {delta} does not refer to head at {head.vol.offset:#x}"
                )
        except kernel.READ_ERRORS as exc:
            issues.add(kernel.failure_reason(exc))


def read_inode(inode):
    """Read verified page-cache ranges in original file coordinates."""
    # Adapted from Volatility 3 v2.28.2 framework/symbols/linux/extensions/
    # __init__.py, inode.get_contents(): retain page and mapping validation,
    # and resolve the index from the ISF on kernels using __folio_index.
    size = int(inode.i_size)
    if size < 0:
        raise ValueError("negative inode size")
    page_size = inode._context.layers[inode.vol.layer_name].page_size
    pages, issues = defaultdict(dict), set()
    try:
        count = (size + page_size - 1) // page_size
        for index, page, head_index, head in cache_pages(inode, count, issues):
            try:
                offset = index * page_size
                data = page.get_content()
                if not data:
                    issues.add(
                        f"cached page content unavailable at file offset {offset}"
                    )
                    continue
                data = data[: min(page_size, size - offset)]
                valid = page_flag(head, "PG_uptodate")
                if not valid:
                    state = "unavailable" if valid is None else "clear"
                    issues.add(
                        f"PG_uptodate {state} on folio at file offset {head_index * page_size}"
                    )
                copies = pages[offset]
                copies[data] = bool(valid) or copies.get(data, False)
            except kernel.READ_ERRORS as exc:
                issues.add(kernel.failure_reason(exc))
    except kernel.READ_ERRORS as exc:
        issues.add(kernel.failure_reason(exc))
    verified, unverified = [], []
    for offset, copies in sorted(pages.items()):
        if len(copies) > 1:
            issues.add(f"conflicting page data at file offset {offset}")
        for data, valid in sorted(copies.items()):
            target = verified if valid and len(copies) == 1 else unverified
            target.append((offset, data))
    return CachedContent(
        size, tuple(verified), tuple(sorted(issues)), tuple(unverified)
    )
