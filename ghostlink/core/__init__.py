"""Core logic: identity, certificates, TLS connections, protocol, and transfers.

The UI must not import networking or key-handling internals directly; it talks to the
controller, which lands in a later phase.
"""
