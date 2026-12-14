"""Exercise admin actions only in isolated temporary directories and PTYs."""
import os
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import admin
import memguard
from metrics import GIB as G


class Inputs(unittest.TestCase):
    def test_units(self):
        for ttl, sec in [("30s",30),("2m",120),("12h",43200),("1d",86400)]:
            self.assertEqual(admin.parse("1100G",ttl), (1100*G,sec))

    def test_pool_ceiling(self):
        self.assertEqual(admin.parse("1880G","1h"), (1880*G,3600))

    def test_invalid(self):
        for cap,ttl in [("768G","1h"),("1881G","1h"),("900G","0s"),("1T","1m"),
                        ("900G",""),("900G","-1h"),("900G","infinite")]:
            with self.assertRaises(ValueError):
                admin.parse(cap,ttl)
        with self.assertRaises(ValueError):
            admin.user_id("root")

    def test_no_home_filter_and_no_root_alias(self):
        passwd = "daemon:x:1:1::/usr/sbin:/bin/false\nother:x:0:0::/root:/bin/sh"
        with patch.object(Path,"read_text",return_value=passwd):
            self.assertEqual(admin.user_id("daemon"),1)
            self.assertEqual(admin.user_id("#20000000"),20000000)
            for name in ("#0","other","#4294967295"):
                with self.assertRaises(ValueError):
                    admin.user_id(name)

    def test_other_uid_access_denied(self):
        with patch.object(os,"geteuid",return_value=1234):
            with self.assertRaises(PermissionError):
                admin.events(4444)
            with self.assertRaises(PermissionError):
                admin.record(1234,"revoke")

    def test_wrong_terminal_and_full_buffer(self):
        tty = os.makedev(136, 7)
        with patch.object(os,"open",return_value=700) as op, patch.object(os,"close") as close, \
             patch.object(os,"fstat") as info, patch.object(os,"write",side_effect=BlockingIOError) as send:
            info.return_value.st_mode = stat.S_IFCHR
            info.return_value.st_uid = 8
            info.return_value.st_rdev = tty
            self.assertFalse(admin.notify(9,tty,88))
            send.assert_not_called()
            self.assertFalse(admin.notify(8,tty,88))
            self.assertTrue(op.call_args.args[1] & os.O_NONBLOCK)
            send.assert_called_once()
            self.assertEqual(close.call_count, 2)

    def test_real_isolated_pty(self):
        master, slave = os.openpty()
        try:
            uid = os.getuid()
            if uid == 0:
                uid = 65534
                os.fchown(slave,uid,-1)
            os.set_blocking(master,False)
            self.assertTrue(admin.notify(uid, os.fstat(slave).st_rdev, 123))
            self.assertIn(b"Job 123", os.read(master,1024))
        finally:
            os.close(slave)
            os.close(master)


@unittest.skipUnless(os.geteuid() == 0, "root-owned isolated database tests")
class Database(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name) / "state"
        p = patch.object(admin, "BASE", self.base)
        p.start()
        self.addCleanup(p.stop)

    def test_expiry_and_revoke(self):
        self.assertEqual(admin.active(), {})
        self.assertFalse(self.base.exists())
        with patch.object(admin.time,"time",return_value=100):
            admin.record(65534,"grant",cap=1100*G,ttl=30)
            self.assertEqual(admin.limits(), {65534:1100*G})
        with patch.object(admin.time,"time",return_value=130):
            self.assertEqual(admin.limits(), {})
        admin.record(65534,"grant",cap=900*G,ttl=40)
        admin.record(65534,"revoke")
        self.assertEqual(admin.limits(), {})
        self.assertEqual([e["kind"] for e in admin.events(65534)], ["revoke","grant","grant"])
        self.assertEqual((self.base/"admin.db").stat().st_mode & 0o777,0o600)

    def test_no_append_or_trust(self):
        admin.record(65534,"revoke")
        copy = self.base/"65534"
        self.assertEqual(copy.stat().st_uid,65534)
        self.assertEqual(copy.stat().st_mode & 0o777,0o400)
        copy.unlink()
        victim = self.base/"unrelated"
        victim.write_text("safe")
        copy.symlink_to(victim)
        admin.record(65534,"revoke")
        self.assertEqual(victim.read_text(),"safe")
        self.assertFalse(copy.is_symlink())
        with patch.object(os,"geteuid",return_value=65534):
            self.assertEqual(len(admin.events(65534)),2)

    def test_unsafe_directory(self):
        self.base.mkdir()
        self.base.chmod(0o777)
        with self.assertRaises(PermissionError):
            admin.record(65534,"revoke")

    def test_admin_cli_end_to_end(self):
        def cli(*args):
            with patch.object(sys,"argv",["memguard",*args]), \
                 patch.object(admin,"user_id",return_value=65534), \
                 patch("sys.stdout",new_callable=io.StringIO) as out:
                self.assertEqual(memguard.main(),0)
                return json.loads(out.getvalue())
        self.assertEqual(cli("grant","test","1000G","--ttl","1h")["ttl"],3600)
        self.assertEqual(cli("grants")["65534"][0],1000*G)
        self.assertEqual(cli("revoke","test")["kind"],"revoke")
        self.assertEqual(cli("grants"),{})
        self.assertEqual(len(cli("events","test")),2)

    def test_failed_transaction_does_not_change_grant(self):
        admin.record(65534,"grant",cap=900*G,ttl=60)
        with self.assertRaises(TypeError):
            admin.record(65534,"revoke",bad=object())
        self.assertEqual(admin.limits(),{65534:900*G})
