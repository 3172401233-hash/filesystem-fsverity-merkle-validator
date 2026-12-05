"""Merkle tree construction helpers (fs-verity layout, SHA-256).

fs-verity packs the hashes of each level into blocks of ``page_size``
bytes, zero-pads the final short block, and hashes those blocks to form
the next level, until a single root hash remains.  The last data page of
a file is hashed as its remaining bytes zero-padded to a full page.
"""

import hashlib

PAGE_SIZE = 4096
HASH_SIZE = hashlib.sha256().digest_size  # 32


def hash_page(data, page_size=PAGE_SIZE):
    """Hash one data page; short (tail) pages are zero-padded."""
    data = bytes(data)
    if len(data) > page_size:
        raise ValueError("page data larger than page_size")
    return hashlib.sha256(data.ljust(page_size, b"\x00")).digest()


def _hash_block(block, page_size):
    return hashlib.sha256(block.ljust(page_size, b"\x00")).digest()


def build_levels(leaf_digests, page_size=PAGE_SIZE):
    """Build all Merkle levels above the given leaf (page) digests.

    Returns a list of levels; ``levels[0]`` is the leaf level and
    ``levels[-1]`` contains exactly one hash (the root), unless the file
    is empty, in which case an empty list is returned.
    """
    if not leaf_digests:
        return []
    hashes_per_block = page_size // HASH_SIZE
    levels = [list(leaf_digests)]
    current = list(leaf_digests)
    while len(current) > 1:
        nxt = []
        for i in range(0, len(current), hashes_per_block):
            nxt.append(_hash_block(b"".join(current[i:i + hashes_per_block]),
                                   page_size))
        levels.append(nxt)
        current = nxt
    return levels


def root_of(levels):
    """Root hash of the tree; empty files hash the empty string."""
    if not levels:
        return hashlib.sha256(b"").digest()
    return levels[-1][0]


def page_count(file_size, page_size=PAGE_SIZE):
    """Number of data pages needed for ``file_size`` bytes."""
    if file_size <= 0:
        return 0
    return -(-file_size // page_size)
