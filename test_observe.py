"""Synthetic regression tests. No workload, signal or filesystem writes."""
from collections import Counter
import json
import os
import socket
import struct
from pathlib import Path
import resource
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import memguard
import metrics as m
import users
from metrics import GIB as G


def row(**changes):
    d = dict.fromkeys(m.PROXY, 0)
    d.update(t=0, host_available=1900*G, limit=2008*G, current=1948*G,
             file=800*G, active_file=700*G, inactive_file=100*G,
             file_dirty=0, file_writeback=0, anon=1148*G)
    d.update(changes)
    return d


class Forecast(unittest.TestCase):
    def test_active_file_is_not_discarded(self):
        self.assertEqual(m.headroom(row()), 700*G)
        self.assertEqual(m.headroom(row(active_file=0, inactive_file=800*G)), 700*G)

    def test_shared_and_dirty_excluded(self):
        self.assertEqual(m.headroom(row(shmem=200*G, file_dirty=80*G,
                                        file_writeback=20*G)), 460*G)
        self.assertEqual(m.headroom(row(file_dirty=801*G)), 60*G)

    def test_checkpoint_not_a_hard_growth_event(self):
        rows = [row(t=0.2*i, file_dirty=i*30*G) for i in range(5)]
        self.assertIsNone(m.trends(rows)[1])

    def test_external_pressure_not_attributed(self):
        rows = [row(t=0.2*i, host_available=(900-250*i)*G) for i in range(4)]
        self.assertEqual(m.headroom(rows[-1]), 150*G)
        self.assertIsNone(m.trends(rows)[1])

    def test_sustained_growth_and_gaps(self):
        rows = [row(t=i*0.2, current=(1828+20*i)*G, anon=(1828+20*i)*G,
                    file=0) for i in range(4)]
        self.assertEqual(m.trends(rows)[1], 1.2)
        self.assertIsNone(m.trends(rows[:3])[1])
        rows[-1]["t"] = 2
        self.assertIsNone(m.trends(rows)[1])

    def test_windows(self):
        rows = [row(t=i/5, anon=i*G) for i in range(51)]
        self.assertEqual(m.trends(rows)[0], {"1":5*G, "3":5*G, "10":5*G})

    def test_psi_elapsed_and_reset(self):
        a, b = dict(t=0, psi={"some":42}), dict(t=.2, psi={"some":20042})
        self.assertEqual(m.psi_pct(a, b, "some"), 10)
        self.assertIsNone(m.psi_pct(b, dict(t=.4, psi={"some":0}), "some"))

    def test_risk_boundaries(self):
        for free, expected in [(256,"normal"), (255,"attention"), (192,"attention"),
                               (191,"warning"), (128,"warning"), (127,"danger"),
                               (64,"danger"), (63,"emergency")]:
            self.assertEqual(m.classify(free*G, None), expected)
        self.assertEqual(m.classify(300*G, 3), "critical")


class Attribution(unittest.TestCase):
    def test_residual_clipped_and_small_drift(self):
        self.assertEqual(users.residual(820*2**20, 522*2**20, 262*2**20, 50), 0)
        self.assertEqual(users.residual(900*G, 500*G, 0, 2), 500*G)

    def test_fork_double_count_is_only_a_flag(self):
        counts = {0:Counter(anon=G), 1001:Counter(anon=900*G, shmem=0, file=100*G)}
        with patch.object(users, "scan", return_value=(counts, {}, 0)), \
             patch.object(users, "shm_status", return_value={}):
            r = users.report(250*G, {1001})
        self.assertNotIn(0, r["uid_stats"])
        self.assertEqual(r["uid_stats"][1001]["raw_flag"], "review")
        self.assertEqual(r["uid_stats"][1001]["residual_hint"], 247*G)

    def test_uid_only_report_sums_without_shm_inventory(self):
        counts = {1001:Counter(anon=G,shmem=2*G,file=3*G)}
        with patch.object(users,"scan",return_value=(counts,{},0)) as scan, \
             patch.object(users,"shm_status") as shm:
            r = users.report(10*G,{1001},details=False,diagnostics=False)
        scan.assert_called_once_with(False)
        shm.assert_not_called()
        self.assertEqual(r["uid_stats"][1001]["rss_total"],6*G)
        self.assertFalse(r["group_hints"])

    def test_incomplete_scan_and_file_rss(self):
        counts = {1001:Counter(anon=G, shmem=0, file=900*G)}
        with patch.object(users, "scan", return_value=(counts, {}, 1)), \
             patch.object(users, "shm_status", return_value={}):
            r = users.report(250*G, {1001})["uid_stats"][1001]
        self.assertIsNone(r["residual_hint"])
        self.assertEqual(r["raw_flag"], "normal")

    def test_all_nonroot_no_home_or_passwd_dependency(self):
        allowed = users.accounts()
        self.assertNotIn(0,allowed)
        self.assertNotIn(-1,allowed)
        self.assertNotIn(4294967295,allowed)
        for uid in (1,7,999,1000,65534,20000000):
            self.assertIn(uid,allowed)
        counts = {u:Counter(anon=G,shmem=0) for u in (0,2,20000000)}
        groups = {(2,3,n):Counter(anon=2*G,shmem=0) for n in range(10,20)}
        groups[20000000,4,5] = Counter(anon=G,shmem=0)
        groups[0,4,6] = Counter(anon=10*G,shmem=0)
        with patch.object(users,"scan",return_value=(counts,groups,0)), \
             patch.object(users,"shm_status",return_value={}):
            r = users.report(3*G, allowed)
        self.assertEqual(set(r["uid_stats"]),{2,20000000})
        self.assertEqual({s["uid"] for s in r["group_hints"]},{2,20000000})

    def test_proc_name_and_pid_fields(self):
        raw = b"12 (a ) b\nc) S 1 222 333 " + b"0 "*15 + b"654 0"
        self.assertEqual(users.parse_stat(raw), (b"S",1,222,333,654))

    def test_shm_thresholds_and_hardlinks(self):
        f = SimpleNamespace(st_mode=0o100600, st_dev=4, st_ino=7,
                            st_blocks=2, st_size=10*G, st_uid=1001)
        item = SimpleNamespace(stat=lambda follow_symlinks:f)
        for pct, status in [(74,"normal"), (75,"warning"), (90,"critical")]:
            v = SimpleNamespace(f_blocks=100, f_bfree=100-pct, f_frsize=4096)
            with patch.object(os, "statvfs", return_value=v), patch.object(os, "scandir") as ls:
                ls.return_value.__enter__.return_value = [item, item]
                r = users.shm_status()
                self.assertEqual(r["level"], status)
                if pct >= 75:
                    self.assertEqual(r["top_visible_blocks"], [(1001,1024)])
                else:
                    ls.assert_not_called()

    def test_fd_limit_respects_hard_and_higher_soft(self):
        for limits, expected in [((1024,4096),4096), ((1024,1048576),65536),
                                 ((70000,1048576),None)]:
            with patch.object(resource, "getrlimit", return_value=limits), \
                 patch.object(resource, "setrlimit") as setter:
                memguard.prepare_fds()
                if expected:
                    setter.assert_called_once_with(resource.RLIMIT_NOFILE, (expected,limits[1]))
                else:
                    setter.assert_not_called()


class Observe(unittest.TestCase):
    def run_sampler(self, level, fresh):
        a,b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with a, b, patch.object(memguard.time, "monotonic", return_value=50), \
             patch.object(memguard, "sample", return_value={"t":50}), \
             patch.object(memguard, "summarize", return_value={"level":level}), \
             patch.object(memguard, "quick_hints", return_value={"partial":True}):
            if fresh:
                b.send(struct.pack("d", 49.5))
            memguard.sampler(a, 1)
            return json.loads(b.recv(16384))

    def test_critical_fallback(self):
        self.assertIn("fallback", self.run_sampler("critical", False))
        self.assertNotIn("fallback", self.run_sampler("emergency", True))
        self.assertNotIn("fallback", self.run_sampler("normal", False))

    def test_zero_time_budget(self):
        self.assertTrue(users.quick_hints(seconds=0)["partial"])


if __name__ == "__main__":
    unittest.main()
