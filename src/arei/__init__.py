"""AREI: declarative, transactional capability manager for coding agents."""

__version__ = "3.0.0"

#: Version of the on-disk configuration format (manifest, registry, profiles,
#: policies and projects). Bumped only for incompatible changes; ``arei
#: migrate`` converts older formats.
CONFIG_SCHEMA_VERSION = 3

#: Version of AREI-owned runtime state (ledger, receipt, journal, snapshots).
STATE_SCHEMA_VERSION = 1
