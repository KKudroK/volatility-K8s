"""Regular-file evidence derived from the shared FD observations."""

from volatility3.framework.symbols import linux


def path_row(record, item, field, path, source, location):
    if not path:
        return record.row(
            item, field, None, source, location, "unreadable", "path not recovered"
        )
    if path.startswith(linux.LinuxUtilities.smear):
        return record.row(
            item,
            field,
            path,
            source,
            location,
            "partial",
            "Volatility could not resolve every path component",
        )
    return record.row(item, field, path, source, location)


def is_unlinked(file_ptr, inode):
    if int(inode.i_nlink) == 0:
        return 1
    dentry = file_ptr.get_dentry()
    return int(not dentry.is_root() and not dentry.d_hash.pprev)


def file_rows(record, fd, location):
    item = fd.item
    unlinked = record.read(
        item,
        "unlinked",
        "inode.i_nlink and dentry.d_hash",
        location,
        lambda: is_unlinked(fd.file, fd.inode),
    )
    yield unlinked
    path = fd.path
    # LinuxUtilities.do_get_path adds both spaces when annotating zero links.
    if (
        unlinked.integer_value == 1
        and path
        and path.startswith(" ")
        and path.endswith(" (deleted)")
    ):
        path = path[1 : -len(" (deleted)")]
    yield path_row(record, item, "path", path, "file.f_path", location)
