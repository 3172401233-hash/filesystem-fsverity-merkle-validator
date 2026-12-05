"""Merkle tree state machine and page validator.

Simulates what happens when a file with fs-verity enabled is appended to
or truncated anyway, so that the Merkle tree and the file size are only
partially updated.  The validator reports which pages still verify,
which digests are invalidated, and the order in which the tree must be
rebuilt to recover.  All data lives in memory; no real files are used.
"""
import hashlib
import hmac
import threading

from .merkle import PAGE_SIZE, build_levels, hash_page, page_count, root_of


class State(object):
    DISABLED = "disabled"        # verity not enabled yet
    ENABLED = "enabled"          # tree and size consistent
    DIRTY = "dirty"              # append/truncate left a partial update
    RECOVERING = "recovering"    # rebuild in progress


class ReadStatus(object):
    VALID = "valid"                      # digest matches the current tree
    INVALID_DIGEST = "invalid_digest"    # page digest mismatch
    MISSING_DIGEST = "missing_digest"    # page exists but tree has no entry
    OUT_OF_RANGE = "out_of_range"        # page beyond current file size
    STALE_ROOT = "stale_root"            # reader holds a superseded root
    NOT_ENABLED = "not_enabled"          # verity not enabled


def sign_root(root, key):
    """Simulated signature: HMAC-SHA256 of the root hash."""
    return hmac.new(key, root, hashlib.sha256).hexdigest()


def digests_for_data(data, page_size=PAGE_SIZE):
    """Split ``data`` into pages and return the per-page digests."""
    data = bytes(data)
    return [
        hash_page(data[i:i + page_size], page_size)
        for i in range(0, len(data), page_size)
    ]


class ReadTicket(object):
    """Snapshot taken by a reader before a concurrent update may land."""

    def __init__(self, version, root, file_size):
        self.version = version
        self.root = root
        self.file_size = file_size


class MerkleStateMachine(object):
    """Tracks file size, page digests, Merkle levels, root and signature."""

    def __init__(self, page_size=PAGE_SIZE, key=b"sim-key"):
        self.page_size = page_size
        self.key = key
        self.lock = threading.RLock()
        self.state = State.DISABLED
        self.file_size = 0
        self.page_digests = {}      # page index -> expected digest
        self.levels = []
        self.root = None
        self.signature = None
        self.version = 0
        self.root_history = []      # old roots: (version, root, file_size)
        self.invalidated = set()    # page indexes with stale/missing digests
        self.tree_coverage = 0      # pages covered by the current tree

    def _snapshot_root(self):
        if self.root is not None:
            self.root_history.append((self.version, self.root, self.file_size))

    def _rebuild(self):
        expected = page_count(self.file_size, self.page_size)
        leaves = [self.page_digests[i]
                  for i in range(expected)
                  if i in self.page_digests]
        if len(leaves) != expected:
            # Tree cannot be complete while digests are missing.
            self.levels = []
            self.root = None
            return
        self.levels = build_levels(leaves, self.page_size)
        self.root = root_of(self.levels)
        self.tree_coverage = expected

    def enable(self, file_size, page_digests, signature=None):
        """Enable verity: install page digests, build tree, store signature."""
        with self.lock:
            expected = page_count(file_size, self.page_size)
            if len(page_digests) != expected:
                raise ValueError(
                    "need %d page digests, got %d" % (expected,
                                                      len(page_digests)))
            self._snapshot_root()
            self.file_size = file_size
            self.page_digests = dict(enumerate(page_digests))
            self.invalidated = set()
            self._rebuild()
            self.signature = signature
            self.tree_coverage = expected
            self.version += 1
            self.state = State.ENABLED
            return self.root

    def append(self, added_size, new_page_digests, update_tree=True):
        """Append ``added_size`` bytes.

        ``update_tree=False`` models the partial-update bug: the file size
        grows and new page digests are recorded, but the Merkle levels and
        root are not recomputed, so the new pages cannot verify against
        the old root and their digests are invalidated.
        """
        if added_size < 0:
            raise ValueError("added_size must be >= 0")
        with self.lock:
            old_pages = page_count(self.file_size, self.page_size)
            self._snapshot_root()
            # Appending to a mid-page EOF rewrites the old tail page.
            if self.file_size % self.page_size and old_pages:
                self.invalidated.add(old_pages - 1)
            self.file_size += added_size
            new_pages = page_count(self.file_size, self.page_size)
            for offset, digest in enumerate(new_page_digests):
                self.page_digests[old_pages + offset] = digest
            for i in range(old_pages, new_pages):
                if i not in self.page_digests:
                    self.invalidated.add(i)
            if update_tree:
                self._rebuild()
                self.state = State.ENABLED
            else:
                # Partial update: size moved, tree did not.
                self.invalidated.update(range(old_pages, new_pages))
                self.state = State.DIRTY
            self.version += 1
            return self.root

    def truncate(self, new_size, tail_digest=None):
        """Truncate to ``new_size``.

        Pages fully beyond the new EOF are dropped and invalidated.  If
        the new EOF lands mid-page, the tail page digest changes; pass
        ``tail_digest`` to update it, otherwise the tail page is
        invalidated (its old digest no longer matches the new contents).
        """
        if new_size < 0 or new_size > self.file_size:
            raise ValueError("bad truncate size")
        with self.lock:
            self._snapshot_root()
            old_pages = page_count(self.file_size, self.page_size)
            self.file_size = new_size
            new_pages = page_count(new_size, self.page_size)
            for i in range(new_pages, old_pages):
                self.page_digests.pop(i, None)
                self.invalidated.add(i)
            if new_size % self.page_size and new_pages:
                tail = new_pages - 1
                if tail_digest is not None:
                    self.page_digests[tail] = tail_digest
                    self.invalidated.discard(tail)
                else:
                    self.invalidated.add(tail)
            self._rebuild()
            self.version += 1
            self.state = State.ENABLED if not self.invalidated else State.DIRTY
            return self.root

    def begin_read(self):
        """Capture a consistent (version, root, size) snapshot."""
        with self.lock:
            return ReadTicket(self.version, self.root, self.file_size)

    def read_page(self, page_index, actual_digest=None, ticket=None):
        """Validate one page.  Returns a ReadStatus value."""
        with self.lock:
            if self.state == State.DISABLED:
                return ReadStatus.NOT_ENABLED
            if ticket is not None and (
                    ticket.version != self.version or ticket.root != self.root):
                return ReadStatus.STALE_ROOT
            if page_index < 0 or \
                    page_index >= page_count(self.file_size, self.page_size):
                return ReadStatus.OUT_OF_RANGE
            if page_index in self.invalidated:
                return ReadStatus.MISSING_DIGEST
            if page_index >= self.tree_coverage:
                # Page is beyond what the (stale) tree covers.
                return ReadStatus.MISSING_DIGEST
            expected = self.page_digests.get(page_index)
            if expected is None:
                return ReadStatus.MISSING_DIGEST
            if actual_digest is not None and actual_digest != expected:
                return ReadStatus.INVALID_DIGEST
            return ReadStatus.VALID

    def verify_signature(self, signature=None):
        """Check the stored (or given) signature against the current root."""
        with self.lock:
            if self.root is None:
                return False
            sig = self.signature if signature is None else signature
            if sig is None:
                return False
            return hmac.compare_digest(sig, sign_root(self.root, self.key))

    def recovery_order(self):
        """Steps to rebuild: pages -> internal levels -> root -> re-sign."""
        with self.lock:
            steps = []
            for page in sorted(self.invalidated):
                steps.append(("page", page))
            for level in range(len(self.levels) - 1):
                steps.append(("level", level))
            steps.append(("root",))
            steps.append(("sign",))
            return steps

    def report(self):
        """Summary: root, error pages, invalidated digests, recovery order."""
        with self.lock:
            error_pages = sorted(self.invalidated)
            return {
                "state": self.state,
                "version": self.version,
                "file_size": self.file_size,
                "root": self.root.hex() if self.root else None,
                "old_roots": [r.hex() for _, r, _ in self.root_history],
                "error_pages": error_pages,
                "invalidated_digests": {
                    i: (self.page_digests[i].hex()
                        if i in self.page_digests else None)
                    for i in error_pages
                },
                "recovery_order": self.recovery_order(),
            }


def run_events(machine, events):
    """Drive the state machine through a list of event tuples.

    Events:
      ("enable", file_size, page_digests[, signature])
      ("append", added_size, new_page_digests[, update_tree])
      ("truncate", new_size[, tail_digest])
      ("read", page_index[, actual_digest])

    Returns (read_results, final_report).
    """
    read_results = []
    for event in events:
        kind = event[0]
        if kind == "enable":
            machine.enable(*event[1:])
        elif kind == "append":
            machine.append(*event[1:])
        elif kind == "truncate":
            machine.truncate(*event[1:])
        elif kind == "read":
            ticket = machine.begin_read()
            actual = event[2] if len(event) > 2 else None
            status = machine.read_page(event[1], actual, ticket=ticket)
            read_results.append((event[1], status))
        else:
            raise ValueError("unknown event %r" % (kind,))
    return read_results, machine.report()
