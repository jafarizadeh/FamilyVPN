import os
from pathlib import Path
import stat
import tempfile
import unittest
from scripts.bynet_certificate_credentials import save_credentials

class CredentialEntryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        os.chmod(self.root,0o700)
        self.values={k:"A"*32 for k in ("application_key","application_secret","consumer_key")}
    def tearDown(self):
        self.temp.cleanup()
    def test_owner_only_and_no_overwrite(self):
        out=self.root/"ovh.ini"
        save_credentials(out,self.values)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode),0o600)
        before=out.read_bytes()
        with self.assertRaises(FileExistsError):save_credentials(out,self.values)
        self.assertEqual(out.read_bytes(),before)
    def test_rejects_shared_parent_and_injection(self):
        os.chmod(self.root,0o755)
        with self.assertRaises(ValueError):save_credentials(self.root/"x",self.values)
        os.chmod(self.root,0o700)
        self.values["consumer_key"]="A"*32+"\nextra = bad"
        with self.assertRaises(ValueError):save_credentials(self.root/"x",self.values)
        self.assertFalse((self.root/"x").exists())
    def test_rejects_symlink_parent_and_target(self):
        real=self.root/"real";real.mkdir(mode=0o700)
        alias=self.root/"alias";alias.symlink_to(real,target_is_directory=True)
        with self.assertRaises(OSError):save_credentials(alias/"ovh.ini",self.values)
        target=self.root/"original";target.write_text("unchanged")
        link=self.root/"ovh.ini";link.symlink_to(target)
        with self.assertRaises(OSError):save_credentials(link,self.values)
        self.assertEqual(target.read_text(),"unchanged")

if __name__=="__main__":unittest.main()
