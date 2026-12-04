"""Expected failures when a dump page or an ISF member is unavailable."""

from volatility3.framework import exceptions

READ_ERRORS = (exceptions.VolatilityException, AttributeError, ValueError, IndexError)


def failure_reason(exc):
    if isinstance(exc, exceptions.InvalidAddressException):
        layer = getattr(exc.layer_name, "name", exc.layer_name)
        return f"{type(exc).__name__} in {layer} at {exc.invalid_address:#x}"
    return str(exc) or type(exc).__name__


def dentry_name(dentry, max_len=255):
    """Read only the bytes covered by a Linux qstr."""
    qstr = dentry.d_name
    length = int(qstr.len)
    if not 0 < length <= 4096 or max_len <= 0 or not qstr.name:
        return ""
    size = min(length, max_len)
    layer = qstr._context.layers[qstr.vol.layer_name]
    data = layer.read(int(qstr.name), size)
    if length != size or len(data) != size or b"\0" in data:
        return ""
    return data.decode("utf-8", "replace")
