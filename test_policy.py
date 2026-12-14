"""Synthetic, non-signalling policy and job boundary tests."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import jobs
from metrics import GIB as G
from policy import decide, evaluate


def sample(raw=800, residual=780, level="normal"):
    group = dict(pgid=80, sid=30, leader_start_ticks=100, raw_delta=8*G)
    hint = dict(uid=1001, aligned_intervals=2, raw_delta=8*G, groups=[group])
    win = dict(intervals=2, interval_s=4, anon_shmem_delta=8*G, uid_hints=[hint])
    return dict(level=level, local_estimate=100*G, growth_Bps={"1":2*G}, shm=dict(level="normal"),
                anon=1100*G, group_hints=[dict(uid=1001, pgid=80, sid=30, leader_start_ticks=100,
                                                anon=raw*G, shmem=0)],
                uid_stats={1001:dict(anon=raw*G, shmem=0, residual_hint=residual*G)},
                uid_raw_delta={1001:4*G}, growth_review=[win])


LEADER = jobs.Member(80, 100, 40, 1001, 30, 80, b"torchrun")
WORKER = jobs.Member(81, 110, 80, 1001, 30, 80, b"python")


class Policy(unittest.TestCase):
    def test_limits(self):
        for raw, flag in [(640,"watch"), (704,"high"), (768,"review")]:
            d = decide(sample(raw, 1), {})
            self.assertEqual(d["action"], "alert")
            self.assertEqual(d["reviews"][0]["flag"], flag)
        self.assertEqual(decide(sample(639, 1), {})["action"], "observe")
        self.assertEqual(decide(sample(768, 768), {})["action"], "candidate")
        self.assertEqual(decide(sample(), {1001:900*G})["reviews"][0]["flag"], "granted")

    def test_uid_limit_across_two_training_jobs(self):
        s = sample(800,780)
        a = s["group_hints"][0]
        a.update(anon=400*G,launcher=True)
        s["group_hints"].append(dict(a,pgid=90))
        with patch.object(jobs,"members",return_value=(LEADER,WORKER)):
            evaluate(s,{},())
        self.assertEqual(s["decision"]["action"],"would_kill")
        self.assertEqual(s["decision"]["target"]["pgid"],80)

    def test_no_single_source(self):
        for raw, residual in [(900, 200), (400, 900)]:
            self.assertNotIn("target", decide(sample(raw, residual), {}))
        s = sample()
        s["group_hints"] = []
        s["growth_review"] = []
        self.assertEqual(decide(s, {})["action"], "alert")

    def test_external_pressure_no_target(self):
        for change in (dict(local_estimate=500*G),dict(growth_Bps={"1":0}),dict(uid_raw_delta={})):
            s = sample(300, 100, "critical")
            s.update(change)
            self.assertNotIn("target", decide(s, {}))

    def test_early_growth_boundary(self):
        for free in (128,191,192,255):
            s = sample(300,100,"critical")
            s.update(local_estimate=free*G, effective_estimate=G, local_tte_s=30)
            d = decide(s,{})
            self.assertEqual(d["action"],"alert")
            self.assertNotIn("target",d)

    def test_incomplete(self):
        for change in (dict(level="unknown"),dict(missed=1),dict(scan_error="x"),
                       dict(dropped=1),dict(sample_gap=True),dict(stale=True)):
            self.assertEqual(decide(dict(sample(), **change), {})["action"], "hold")

    def test_growth_never_authorizes_or_verifies_below_limits(self):
        for free in (128,160,300):
            s = sample(300,200,"critical")
            s.update(limit=2008*G, local_estimate=free*G, local_tte_s=0.1)
            with patch.object(jobs,"members") as verify:
                self.assertFalse(evaluate(s,{},()))
                verify.assert_not_called()
                self.assertEqual(s["decision"]["action"],"alert")

    def test_exact_limit_kills_on_first_verified_scan(self):
        s = sample(768,768)
        with patch.object(jobs,"members",return_value=(LEADER,WORKER)):
            evaluate(s,{},())
            self.assertEqual(s["decision"]["action"],"would_kill")

    def test_personal_without_any_growth(self):
        s = sample()
        s["growth_review"] = []
        s["uid_raw_delta"] = {1001:0}
        with patch.object(jobs,"members",return_value=(LEADER,WORKER)):
            old = evaluate(s,{},())
            self.assertEqual(s["decision"]["action"],"would_kill")
            evaluate(s,{},old)
            self.assertEqual(s["decision"]["reason"],"personal_limit")
            self.assertEqual(s["decision"]["action"],"would_kill")
            self.assertFalse(evaluate(s,{1001:900*G},old))
            self.assertEqual(s["decision"]["action"],"alert")

    def test_quota_not_attributed_to_minor_group_or_duplicated_anon(self):
        s = sample()
        s["growth_review"] = []
        s["group_hints"][0]["anon"] = 20*G
        self.assertNotIn("target",decide(s,{}))
        duplicated = sample(2000,800)
        duplicated["growth_review"] = []
        self.assertNotIn("target",decide(duplicated,{}))

    def test_growth_cannot_bypass_group_safety(self):
        s = sample()
        s["group_hints"][0]["anon"] = 300*G
        self.assertNotIn("target",decide(s,{}))

    def test_root_and_shm(self):
        s = sample()
        s["uid_stats"] = {0:s["uid_stats"][1001]}
        s["shm"]["level"] = "warning"
        self.assertEqual(decide(s, {})["reason"], "shm")


class Boundary(unittest.TestCase):
    def check(self, leader=LEADER, worker=WORKER, state=b"S"):
        target = decide(sample(), {})["target"]
        with patch.object(jobs.os, "listdir", return_value=["80","81"]), patch.object(
                jobs, "inspect", side_effect=[(leader,b"S"),(worker,state)]):
            return jobs.members(target)

    def test_valid_and_zombie(self):
        self.assertEqual(self.check(), (LEADER,WORKER))
        self.assertEqual(self.check(state=b"Z"), (LEADER,))

    def test_protected_or_incomplete(self):
        for change in (dict(uid=0),dict(uid=1234),dict(name=b"sshd"),dict(name=b"node"),
                       dict(ppid=1),dict(sid=88),dict(pgid=99),dict(ppid=81)):
            self.assertFalse(self.check(worker=WORKER._replace(**change)))
        self.assertFalse(self.check(state=b"D"))
        self.assertFalse(self.check(leader=LEADER._replace(start=101)))
        self.assertFalse(self.check(leader=LEADER._replace(name=b"bash")))
