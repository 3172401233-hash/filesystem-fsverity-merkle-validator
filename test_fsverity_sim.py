"""Unit tests for the fs-verity Merkle tree state machine simulation."""
import hashlib
import threading
import unittest

from fsverity_sim.merkle import (
    HASH_SIZE,
    PAGE_SIZE,
    build_levels,
    hash_page,
    page_count,
    root_of,
)
from fsverity_sim.state import (
    MerkleStateMachine,
    ReadStatus,
    State,
    digests_for_data,
    run_events,
    sign_root,
)

KEY = b"test-key"


def make_machine(data, page_size=PAGE_SIZE, key=KEY, sign=True):
    machine = MerkleStateMachine(page_size=page_size, key=key)
    digests = digests_for_data(data, page_size)
    machine.enable(len(data), digests)
    if sign:
        machine.signature = sign_root(machine.root, key)
    return machine, digests


class MerkleTreeTest(unittest.TestCase):
    def test_single_page_root_is_leaf(self):
        levels = build_levels([hash_page(b"hello")])
        self.assertEqual(len(levels), 1)
        self.assertEqual(root_of(levels), hash_page(b"hello"))

    def test_two_level_root_matches_manual_hash(self):
        leaves = [hash_page(b"a" * PAGE_SIZE), hash_page(b"b" * 10)]
        levels = build_levels(leaves)
        block = b"".join(leaves).ljust(PAGE_SIZE, b"\x00")
        self.assertEqual(root_of(levels), hashlib.sha256(block).digest())
        self.assertEqual(len(levels), 2)

    def test_empty_file_root(self):
        self.assertEqual(build_levels([]), [])
        self.assertEqual(root_of([]), hashlib.sha256(b"").digest())

    def test_tail_page_zero_padded(self):
        padded = b"abc" + b"\x00" * (PAGE_SIZE - 3)
        self.assertEqual(hash_page(b"abc"),
                         hashlib.sha256(padded).digest())

    def test_page_count(self):
        self.assertEqual(page_count(0), 0)
        self.assertEqual(page_count(1), 1)
        self.assertEqual(page_count(PAGE_SIZE), 1)
        self.assertEqual(page_count(PAGE_SIZE + 1), 2)

    def test_hashes_per_block_fanout(self):
        # PAGE_SIZE / HASH_SIZE leaves fit in one internal block.
        fanout = PAGE_SIZE // HASH_SIZE
        leaves = [hash_page(bytes([i]) * 100) for i in range(fanout)]
        self.assertEqual(len(build_levels(leaves)), 2)
        leaves.append(hash_page(b"overflow"))
        self.assertEqual(len(build_levels(leaves)), 3)


class EnableAndReadTest(unittest.TestCase):
    def test_all_pages_valid_after_enable(self):
        data = b"x" * (2 * PAGE_SIZE + 7)
        machine, digests = make_machine(data)
        for i in range(3):
            self.assertEqual(machine.read_page(i, digests[i]),
                             ReadStatus.VALID)
        self.assertEqual(machine.state, State.ENABLED)

    def test_wrong_digest_rejected(self):
        machine, digests = make_machine(b"y" * PAGE_SIZE)
        bad = hashlib.sha256(b"forged").digest()
        self.assertEqual(machine.read_page(0, bad), ReadStatus.INVALID_DIGEST)

    def test_out_of_range_and_not_enabled(self):
        machine, _ = make_machine(b"z" * PAGE_SIZE)
        self.assertEqual(machine.read_page(1), ReadStatus.OUT_OF_RANGE)
        fresh = MerkleStateMachine()
        self.assertEqual(fresh.read_page(0), ReadStatus.NOT_ENABLED)

    def test_signature_verification(self):
        machine, _ = make_machine(b"s" * PAGE_SIZE)
        self.assertTrue(machine.verify_signature())
        forged = sign_root(machine.root, b"wrong-key")
        self.assertFalse(machine.verify_signature(forged))

    def test_enable_rejects_wrong_digest_count(self):
        machine = MerkleStateMachine()
        with self.assertRaises(ValueError):
            machine.enable(PAGE_SIZE * 2, [hash_page(b"only-one")])


class AppendTest(unittest.TestCase):
    def test_partial_append_invalidates_new_pages_only(self):
        data = b"a" * (2 * PAGE_SIZE)
        machine, digests = make_machine(data)
        old_root = machine.root
        new_digests = digests_for_data(b"n" * PAGE_SIZE)
        machine.append(PAGE_SIZE, new_digests, update_tree=False)

        self.assertEqual(machine.state, State.DIRTY)
        # Old pages still verify against the old tree.
        self.assertEqual(machine.read_page(0, digests[0]), ReadStatus.VALID)
        self.assertEqual(machine.read_page(1, digests[1]), ReadStatus.VALID)
        # The new page is correct on disk but rejected: tree not updated.
        self.assertEqual(machine.read_page(2, new_digests[0]),
                         ReadStatus.MISSING_DIGEST)
        # Root unchanged; old root recorded in history.
        self.assertEqual(machine.root, old_root)
        self.assertEqual(machine.root_history[-1][1], old_root)

        report = machine.report()
        self.assertEqual(report["error_pages"], [2])
        self.assertEqual(report["invalidated_digests"][2],
                         new_digests[0].hex())

    def test_append_with_tree_update_recovers(self):
        machine, digests = make_machine(b"a" * PAGE_SIZE)
        new_digests = digests_for_data(b"n" * PAGE_SIZE)
        machine.append(PAGE_SIZE, new_digests, update_tree=True)
        self.assertEqual(machine.state, State.ENABLED)
        self.assertEqual(machine.read_page(1, new_digests[0]),
                         ReadStatus.VALID)

    def test_append_to_mid_page_eof_invalidates_tail(self):
        machine, _ = make_machine(b"a" * (PAGE_SIZE + 5))
        machine.append(PAGE_SIZE, digests_for_data(b"n" * PAGE_SIZE),
                       update_tree=True)
        # Old tail page 1 was rewritten by the append.
        self.assertEqual(machine.read_page(1), ReadStatus.MISSING_DIGEST)


class TruncateTest(unittest.TestCase):
    def test_truncate_drops_pages_and_keeps_old_root(self):
        machine, digests = make_machine(b"t" * (3 * PAGE_SIZE))
        old_root = machine.root
        machine.truncate(PAGE_SIZE)
        self.assertEqual(machine.read_page(0, digests[0]), ReadStatus.VALID)
        self.assertEqual(machine.read_page(1), ReadStatus.OUT_OF_RANGE)
        self.assertNotEqual(machine.root, old_root)
        self.assertIn(old_root, [r for _, r, _ in machine.root_history])

    def test_truncate_mid_page_without_tail_digest_invalidates_tail(self):
        machine, _ = make_machine(b"t" * (2 * PAGE_SIZE))
        machine.truncate(PAGE_SIZE + 10)
        self.assertEqual(machine.read_page(1), ReadStatus.MISSING_DIGEST)
        self.assertEqual(machine.report()["error_pages"], [1])

    def test_truncate_mid_page_with_tail_digest(self):
        data = b"t" * (2 * PAGE_SIZE)
        machine, _ = make_machine(data)
        tail = hash_page(data[PAGE_SIZE:PAGE_SIZE + 10])
        machine.truncate(PAGE_SIZE + 10, tail_digest=tail)
        self.assertEqual(machine.read_page(1, tail), ReadStatus.VALID)

    def test_truncate_rejects_growth(self):
        machine, _ = make_machine(b"t" * PAGE_SIZE)
        with self.assertRaises(ValueError):
            machine.truncate(2 * PAGE_SIZE)


class ConcurrencyTest(unittest.TestCase):
    def test_stale_ticket_detected_after_update(self):
        machine, digests = make_machine(b"c" * PAGE_SIZE)
        ticket = machine.begin_read()
        machine.append(PAGE_SIZE, digests_for_data(b"n" * PAGE_SIZE),
                       update_tree=True)
        self.assertEqual(machine.read_page(0, digests[0], ticket=ticket),
                         ReadStatus.STALE_ROOT)
        # A fresh ticket reads fine.
        self.assertEqual(machine.read_page(0, digests[0],
                                           ticket=machine.begin_read()),
                         ReadStatus.VALID)

    def test_concurrent_updates_are_serialized(self):
        machine, _ = make_machine(b"c" * PAGE_SIZE)
        errors = []

        def worker():
            try:
                for _ in range(50):
                    machine.append(PAGE_SIZE,
                                   digests_for_data(b"n" * PAGE_SIZE),
                                   update_tree=True)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(machine.file_size, PAGE_SIZE * (1 + 200))
        self.assertEqual(machine.version, 1 + 200)
        self.assertEqual(machine.state, State.ENABLED)


class RecoveryOrderTest(unittest.TestCase):
    def test_recovery_order_pages_then_levels_then_root_then_sign(self):
        machine, _ = make_machine(b"r" * (3 * PAGE_SIZE))
        machine.append(PAGE_SIZE, digests_for_data(b"n" * PAGE_SIZE),
                       update_tree=False)
        order = machine.recovery_order()
        self.assertEqual(order[0], ("page", 3))
        self.assertEqual(order[-2], ("root",))
        self.assertEqual(order[-1], ("sign",))
        kinds = [step[0] for step in order]
        self.assertLess(kinds.index("page"), kinds.index("root"))


class RunEventsTest(unittest.TestCase):
    def test_full_event_sequence(self):
        data = b"d" * (2 * PAGE_SIZE)
        digests = digests_for_data(data)
        extra = digests_for_data(b"e" * PAGE_SIZE)
        machine = MerkleStateMachine(key=KEY)
        events = [
            ("enable", len(data), digests),
            ("read", 0, digests[0]),
            ("append", PAGE_SIZE, extra, False),
            ("read", 0, digests[0]),
            ("read", 2, extra[0]),
            ("truncate", PAGE_SIZE),
            ("read", 1),
        ]
        results, report = run_events(machine, events)
        statuses = [status for _, status in results]
        self.assertEqual(statuses, [
            ReadStatus.VALID,
            ReadStatus.VALID,
            ReadStatus.MISSING_DIGEST,
            ReadStatus.OUT_OF_RANGE,
        ])
        self.assertEqual(report["file_size"], PAGE_SIZE)
        self.assertEqual(len(report["old_roots"]), 2)
        self.assertIsNotNone(report["root"])


if __name__ == "__main__":
    unittest.main()
