"""A finite quota must not reconstruct spendable credit from an incomplete sample."""
import tempfile
import unittest

from backend.bynet.errors import Error
from backend.bynet.state import Store


class IndeterminateBudgetReview(unittest.TestCase):
    def test_one_extra_byte_does_not_restore_unknown_old_headroom(self):
        with tempfile.TemporaryDirectory() as root:
            store = Store.initialize(root)
            try:
                status, _ = store.create({"owner_label": "fixture", "label": "finite budget",
                                          "platform": "android", "core_version": "1.12.0",
                                          "quota_bytes": 1000})
                identity = status["id"]
                epoch, _ = store.begin_epoch(identity)
                store.account(identity, epoch, 10, 5)
                store.close_epoch(identity, epoch, uncertain=True, reason="runtime_unavailable")
                self.assertEqual(store.status(identity)["used_bytes"], 15)
                with self.assertRaises(Error):
                    store.begin_epoch(identity)
                try:
                    store.mutate(identity, "renew", {"quota_bytes": 1001})
                except Error:
                    # An explicitly rejected change may require an independent
                    # operator reconciliation; it must leave the held epoch closed.
                    with self.assertRaises(Error):
                        store.begin_epoch(identity)
                    self.assertEqual(store.status(identity)["used_bytes"], 15)
                    return
                new = store.status(identity)
                self.assertEqual(new["used_bytes"], 15)
                self.assertTrue(new["accounting_uncertain"])
                self.assertLessEqual(new["remaining_bytes"], 1)
                self.assertGreaterEqual(new["remaining_bytes"], 0)
                if new["remaining_bytes"]:
                    epoch, _ = store.begin_epoch(identity)
                    store.account(identity, epoch, 1, 0)
                    charged = store.status(identity)
                    self.assertEqual(charged["remaining_bytes"], 0)
                    self.assertEqual(charged["status"], "exhausted")
                    self.assertEqual(charged["used_bytes"], 16)
            finally:
                store.close()
