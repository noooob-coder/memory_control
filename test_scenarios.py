"""Replay synthetic cgroup and UID samples through review, policy and summary."""
from collections import deque
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import jobs
import metrics
from metrics import GIB as G
from policy import evaluate
from review import annotate, summary
from test_observe import row
from test_policy import LEADER, WORKER


def replay(kind, grant=None):
    snapshots = deque(maxlen=55)
    history = deque(maxlen=55)
    confirmed = ()
    records = []
    with patch.object(jobs,"members",return_value=(LEADER,WORKER)):
        for i in range(41):
            # Events are numbers only: never allocate the simulated GiB.
            inc = i*G
            own = 300*G + inc
            m = row(t=i/5, current=1790*G+inc, anon=1700*G+inc, file=0,
                    events=dict(max=0,oom=0,oom_kill=0),psi=dict(some=0,full=0))
            if kind == "personal":
                own += 500*G
                m.update(current=1100*G+inc,anon=1000*G+inc)
            if kind in ("steady","falling","recovered","unconfirmed"):
                own = (800-i if kind == "recovered" else 820-i if kind == "falling" else 800)*G
                m.update(current=1150*G,anon=1100*G)
            if kind == "fork":
                own *= 8
                m.update(current=1790*G,anon=1700*G)
            if kind == "host":
                m.update(file=700*G,anon=1000*G+inc,host_available=50*G)
            if kind == "checkpoint":
                m.update(current=1800*G+inc,anon=1400*G,file=400*G+inc,
                         file_dirty=390*G+inc)
            if kind == "urgent":
                m.update(current=1890*G+inc)
            if kind == "shm":
                m.update(current=800*G,anon=740*G)
            snapshots.append(m)
            if i%2:
                continue
            packet = metrics.summarize(snapshots)
            uid = dict(anon=own,shmem=0,residual_hint=min(own,m["anon"]-900*G),
                       raw_flag="review" if own>=768*G else "normal")
            if kind in ("personal","steady","falling","recovered"):
                uid["residual_hint"] = own-2*G
            packet.update(seq=i+1,samples_requested=41,mode="dry-run",dropped=0,
                          missed=int(kind=="miss" and i%6==0),uid_stats={1001:uid},
                          group_hints=[dict(uid=1001,pgid=80,sid=30,leader_start_ticks=100,
                                            anon=own,shmem=0)],
                          shm=dict(level="critical",percent=95) if kind=="shm"
                          else dict(level="normal",percent=1))
            annotate(history,m["t"],packet)
            confirmed = evaluate(packet,grant or {},confirmed)
            records.append(json.dumps(packet))
    return summary(records)


class Scenarios(unittest.TestCase):
    def test_danger_and_urgent(self):
        for kind,action in [("danger","would_term"),("urgent","would_kill")]:
            result = replay(kind)
            self.assertTrue(result["reached_end"])
            self.assertGreater(result["decisions"][action],0)

    def test_grant_and_default_limit(self):
        self.assertGreater(replay("personal")["decisions"]["would_term"],0)
        self.assertEqual(replay("personal",{1001:1000*G})["decisions"]["would_term"],0)

    def test_personal_limit_without_growth_or_pressure(self):
        for kind in ("steady", "falling"):
            with self.subTest(kind=kind):
                result = replay(kind)
                self.assertEqual(result["levels"]["normal"],21)
                self.assertGreater(result["decisions"]["would_term"],0)
                self.assertEqual(result["decisions"]["would_kill"],0)
        self.assertEqual(replay("steady",{1001:900*G})["decisions"]["would_term"],0)
        self.assertEqual(replay("unconfirmed")["decisions"]["would_term"],0)
        self.assertGreater(replay("recovered")["decisions"]["alert"],0)

    def test_no_false_candidates(self):
        for kind in ("host","checkpoint","fork","shm","miss"):
            with self.subTest(kind=kind):
                result = replay(kind)
                self.assertEqual(result["decisions"]["would_kill"],0)
                self.assertEqual(result["decisions"]["would_term"],0)
                if kind == "miss":
                    self.assertGreater(result["quality"]["incomplete_scans"],0)
                if kind == "shm":
                    self.assertEqual(result["shm_levels"]["critical"],21)
