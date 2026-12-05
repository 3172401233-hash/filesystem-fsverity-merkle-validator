"""Pure-Python simulation of an fs-verity style Merkle tree state machine.

This package never touches real filesystems, encrypted files, or kernel
fs-verity interfaces.  Everything operates on in-memory digests so the
behaviour of partial append/truncate updates can be studied safely.
"""

from .merkle import PAGE_SIZE, HASH_SIZE, build_levels, hash_page, root_of
from .state import (
    MerkleStateMachine,
    ReadStatus,
    State,
    digests_for_data,
    run_events,
    sign_root,
)

__all__ = [
    "PAGE_SIZE",
    "HASH_SIZE",
    "build_levels",
    "hash_page",
    "root_of",
    "MerkleStateMachine",
    "ReadStatus",
    "State",
    "digests_for_data",
    "run_events",
    "sign_root",
]
