"""Exceptions raised by tgvault."""


class VaultError(Exception):
    """A vault operation can't proceed; the message says why."""


class IntegrityError(VaultError):
    """Stored data failed authentication: wrong passphrase, corruption or tampering."""
