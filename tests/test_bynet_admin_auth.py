"""Administrator password/session checks, synthetic local state only."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from backend.bynet import admin_auth
from backend.bynet.errors import Error
from backend.bynet.state import Store

PASSWORD = "Synthetic passphrase 2026!"
OTHER = "Another synthetic passphrase"


class PasswordSessions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store.initialize(Path(self.temp.name))
        self.addCleanup(self.store.close)
        self.now = 100.0
        self.sessions = admin_auth.Sessions(clock=lambda:self.now)

    def test_hash_and_reopen_and_session_lifecycle(self):
        with self.assertRaises(Error) as caught:
            self.sessions.login(self.store, {"password":PASSWORD})
        self.assertEqual(caught.exception.code, "password_setup_required")
        admin_auth.set_password(self.store, PASSWORD)
        first = admin_auth.read_record(self.store)
        self.assertIsNotNone(admin_auth.RECORD.fullmatch(first))
        self.assertNotIn(PASSWORD, first)
        reopened = Store(Path(self.temp.name))
        try:
            self.assertEqual(admin_auth.read_record(reopened), first)
            with self.assertRaises(Error) as caught:
                self.sessions.login(reopened, {"password":OTHER})
            self.assertEqual(caught.exception.status, 401)
            token = self.sessions.login(reopened, {"password":PASSWORD})["session_token"]
            self.assertNotIn(token, self.sessions.sessions)
            self.assertTrue(self.sessions.authorize(reopened, token))
            self.assertFalse(admin_auth.Sessions().authorize(reopened, token))
            self.sessions.logout(token)
            self.assertFalse(self.sessions.authorize(reopened, token))
            token = self.sessions.login(reopened, {"password":PASSWORD})["session_token"]
            self.now += admin_auth.SESSION_SECONDS
            self.assertFalse(self.sessions.authorize(reopened, token))
            token = self.sessions.login(reopened, {"password":PASSWORD})["session_token"]
            admin_auth.set_password(reopened, OTHER)
            self.assertNotEqual(admin_auth.read_record(reopened), first)
            self.assertFalse(self.sessions.authorize(reopened, token))
            self.assertTrue(self.sessions.authorize(reopened,
                self.sessions.login(reopened, {"password":OTHER})["session_token"]))
        finally:
            reopened.close()

    def test_rate_limit_and_single_kdf(self):
        admin_auth.set_password(self.store, PASSWORD)
        # Malformed short passwords are also counted, but cost no KDF.
        for _ in range(admin_auth.ATTEMPTS):
            with self.assertRaises(Error) as caught:
                self.sessions.login(self.store, {"password":"short"})
            self.assertEqual(caught.exception.status, 401)
        with mock.patch.object(admin_auth, "derive") as derive:
            with self.assertRaises(Error) as caught:
                self.sessions.login(self.store, {"password":PASSWORD})
            self.assertEqual(caught.exception.status, 429)
            derive.assert_not_called()
        self.now += admin_auth.WINDOW
        with self.sessions.verify_lock:
            with self.assertRaises(Error) as caught:
                self.sessions.login(self.store, {"password":PASSWORD})
            self.assertEqual(caught.exception.status, 429)
        token = self.sessions.login(self.store, {"password":PASSWORD})["session_token"]
        self.assertTrue(self.sessions.authorize(self.store, token))

    def test_validation_and_noninteractive_setup(self):
        for value in ("short", "a"*129, "123456789012\n", None, "a"*12+"\ud800"):
            with self.assertRaises(Error):
                admin_auth.set_password(self.store, value)
        with mock.patch.object(admin_auth.sys.stdin, "isatty", return_value=False), mock.patch.object(admin_auth.getpass, "getpass") as prompt:
            with self.assertRaises(Error):
                admin_auth.prompt_password(self.store)
            prompt.assert_not_called()
        with mock.patch.object(admin_auth.sys.stdin, "isatty", return_value=True), mock.patch.object(admin_auth.getpass, "getpass", side_effect=[PASSWORD,OTHER]):
            with self.assertRaises(Error):
                admin_auth.prompt_password(self.store)
        self.assertIsNone(admin_auth.read_record(self.store))

    def test_malformed_record_fails_closed(self):
        with self.store.transaction():
            self.store.db.execute("INSERT INTO meta VALUES (?,?)", (admin_auth.PASSWORD_KEY, "invalid"))
        with self.assertRaises(Error) as caught:
            self.sessions.login(self.store, {"password":PASSWORD})
        self.assertEqual(caught.exception.status, 503)
        self.assertEqual(self.sessions.sessions, {})
