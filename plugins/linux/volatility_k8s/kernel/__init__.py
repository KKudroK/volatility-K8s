"""Expected failures when a dump page or an ISF member is unavailable."""

from volatility3.framework import exceptions

READ_ERRORS = (exceptions.VolatilityException, AttributeError, ValueError, IndexError)


def failure_reason(exc):
    if isinstance(exc, exceptions.InvalidAddressException):
        layer = getattr(exc.layer_name, "name", exc.layer_name)
        return f"{type(exc).__name__} in {layer} at {exc.invalid_address:#x}"
    return str(exc) or type(exc).__name__
