"""Reserve boundary and competing jobs. Numeric fixtures only."""
import sys
from pathlib import Path
from unittest.mock import patch
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import jobs
import metrics
from review import annotate
from collections import deque
from test_observe import row
from metrics import GIB as G
from policy import evaluate


def snapshot(free=88, amounts=(640,640,640)):
    users = {}
    groups = []
    for uid, amount in enumerate(amounts,1001):
        users[uid] = dict(anon=amount*G, shmem=0, residual_hint=(amount-2)*G)
        groups.append(dict(uid=uid, pgid=uid+100, sid=200, leader_start_ticks=uid,
                           anon=amount*G, shmem=0))
    return dict(level=metrics.classify(free*G,None),
                limit=2008*G, local_estimate=free*G, effective_estimate=free*G,
                anon=(2008-free)*G, shmem=0, uid_stats=users, group_hints=groups,
                growth_Bps={"1":0}, growth_review=[], shm=dict(level="normal"))


def verified(target):
    return (jobs.Member(target["pgid"],target["leader_start_ticks"],20,
                        target["uid"],target["sid"],target["pgid"],b"torchrun"),)


@patch.object(jobs, "members", side_effect=verified)
class Reserve(unittest.TestCase):
    def test_580_each_without_growth(self, check):
        r = snapshot(268,(580,580,580))
        self.assertFalse(evaluate(r,{},()))
        self.assertEqual(r["decision"]["action"],"observe")
        check.assert_not_called()

    def test_prealert_and_preconfirmation(self, check):
        r = snapshot(192,(600,600,616))
        self.assertFalse(evaluate(r,{},()))
        self.assertEqual(r["decision"]["action"],"alert")
        check.assert_not_called()
        r = snapshot(128,(620,620,640))
        previous = evaluate(r,{},())
        self.assertEqual(previous[0].uid,1003)
        self.assertEqual(r["decision"]["action"],"alert")
        r = snapshot(127,(620,620,641))
        evaluate(r,{},previous)
        self.assertEqual(r["decision"]["action"],"would_term")

    def test_local_tte_override_and_host_only(self, check):
        for step, expected in ((20,"would_kill"),(19,"alert")):
            rows = [row(t=i/5, current=(1708-(3-i)*step)*G, file=0,
                        anon=(1708-(3-i)*step)*G, host_available=10*G,
                        events={},psi=dict(some=0,full=0)) for i in range(4)]
            r = dict(snapshot(300,(550,550,608)),**metrics.summarize(rows))
            self.assertEqual(r["level"],"critical")
            previous = evaluate(r,{},())
            evaluate(r,{},previous)
            self.assertEqual(r["decision"]["action"],expected)
            if expected=="alert":
                self.assertNotIn("target",r["decision"])

    def test_emergency_tie_and_grants(self, check):
        r = snapshot(58,(650,650,650))
        grants = {1001:1100*G,1002:1100*G,1003:1100*G}
        previous = evaluate(r,grants,())
        r["group_hints"].reverse()
        evaluate(r,grants,previous)
        self.assertEqual(r["decision"]["action"],"would_kill")
        self.assertEqual(r["decision"]["target"]["uid"],1001)

    def test_grace_boundaries_and_recovery(self, check):
        for free,grace in ((127,1),(100,1),(64,1),(63,0)):
            r = snapshot(free,(550,600,550))
            previous = evaluate(r,{},())
            evaluate(r,{},previous)
            self.assertEqual(r["decision"]["grace_s"],grace)
            self.assertEqual(r["decision"]["target"]["uid"],1002)
            r["local_estimate"] = 192*G
            self.assertFalse(evaluate(r,{},previous))
            self.assertNotIn("target",r["decision"])

    def test_skip_unverified_retired_and_root(self, check):
        check.side_effect = lambda target: () if target["uid"] == 1002 else verified(target)
        r = snapshot(88,(630,660,630))
        r["uid_stats"][0] = dict(anon=800*G, shmem=0, residual_hint=800*G)
        r["group_hints"].insert(0,dict(r["group_hints"][0],uid=0,anon=800*G))
        retired = {(1001,1101,1001)}
        group = evaluate(r,{},(),retired=retired)
        self.assertEqual(group[0].uid,1003)
        self.assertNotIn(0,[c.args[0]["uid"] for c in check.call_args_list])

    def test_gaps_host_only_and_no_job(self, check):
        for changes in (dict(missed=1),dict(stale=True),dict(dropped=1),
                        dict(scan_error="x"),dict(sample_gap=True),dict(level="unknown"),
                        dict(local_estimate=600*G),dict(group_hints=[])):
            r = dict(snapshot(),**changes)
            self.assertEqual(evaluate(r,{},()),())
            self.assertNotIn("target",r["decision"])
        check.assert_not_called()

    def test_simultaneous_growth_and_steady(self, check):
        for rates in ((0,0,0),(2,2,2),(3,3,0),(6,0,0)):
            history = deque()
            previous = ()
            for i in range(11):
                sizes = [640 - (10-i)*rate for rate in rates]
                r = snapshot(2008-sum(sizes), sizes)
                annotate(history, i*0.4, r)
                previous = evaluate(r,{},previous)
            self.assertEqual(r["decision"]["action"],"would_term")
            self.assertEqual(r["decision"]["reason"],"global_reserve")

    def test_confirmed_leader_stays_pinned(self, check):
        r = snapshot()
        first = evaluate(r,{},())
        r = snapshot(88,(620,650,650))
        active = (1001,1101,1001)
        self.assertEqual(evaluate(r,{},first,active=active), first)
        r["local_estimate"] = 400*G
        self.assertFalse(evaluate(r,{},first,active=active))
        self.assertNotIn("target",r["decision"])

    def test_writeback_dip_bounded(self, check):
        rows = [row(t=i/5, current=1908*G, file_dirty=400*G, file=400*G,
                    anon=1508*G, events={}, psi=dict(some=0,full=0)) for i in range(51)]
        self.assertIsNone(metrics.reserve_grace(metrics.summarize(rows[:40])))
        self.assertEqual(metrics.reserve_grace(metrics.summarize(rows)),1)
        rows[0]["current"] = 1958*G
        self.assertEqual(metrics.reserve_grace(metrics.summarize(rows[:1])),0)
