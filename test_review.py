"""Synthetic attribution and replay: no real signals, files or memory load."""
from collections import deque
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import memguard
from review import annotate, summary


def packet(seq, total, raw, leader=123, **extra):
    stats = dict(anon=raw, shmem=0, raw_flag="normal", residual_hint=0)
    group = dict(uid=1001, sid=30, pgid=40, anon=raw, shmem=0)
    if leader is not None:
        group["leader_start_ticks"] = leader
    d = dict(mode="observe", seq=seq, samples_requested=21, dropped=0,
             anon=total, shmem=0, missed=0, level="normal", effective_estimate=500,
             events=dict(max=1, oom=4, oom_kill=2), uid_stats={1001:stats},
             group_hints=[group], shm=dict(percent=15, level="normal"))
    d.update(extra)
    return d


class Growth(unittest.TestCase):
    def test_two_windows_and_bounded_history(self):
        history = deque()
        for i in range(8):
            row = packet(1+i*10, 2*i, 4*i)
            annotate(history, 2*i, row)
        self.assertEqual(len(history), 6)
        self.assertEqual(row["uid_raw_delta"], {1001:4})
        short, long = row["growth_review"]
        self.assertEqual((short["interval_s"], long["interval_s"]), (2, 10))
        self.assertEqual(long["anon_shmem_delta"], 10)
        uid, = long["uid_hints"]
        self.assertEqual((uid["aligned_intervals"], uid["raw_delta"]), (5, 20))
        self.assertEqual(uid["groups"][0]["pgid"], 40)

    def test_fast_scans_need_two_seconds(self):
        history = deque()
        for i in range(5):
            row = packet(1+i*2, i, i)
            annotate(history, i*.4, row)
            self.assertEqual(row["growth_review"], [])
        row = packet(11, 5, 5)
        annotate(history, 2, row)
        self.assertEqual(len(row["growth_review"]), 1)

    def test_fork_only_and_host_pressure_no_hint(self):
        h = deque()
        annotate(h, 0, packet(1, 100, 100))
        row = packet(11, 100, 800, effective_estimate=1, level="emergency")
        annotate(h, 2, row)
        self.assertEqual(row["growth_review"][0]["uid_hints"], [])

    def test_new_uid_and_shmem_but_not_file_growth(self):
        h = deque()
        annotate(h, 0, packet(1, 10, 0, uid_stats={}, group_hints=[]))
        row = packet(11, 10, 0, shmem=25)
        row["uid_stats"][1001].update(shmem=25, file=400)
        annotate(h, 2, row)
        hint, = row["growth_review"][0]["uid_hints"]
        self.assertEqual(hint["raw_delta"], 25)
        self.assertEqual(hint["groups"], [])

    def test_disjoint_growth_no_hint(self):
        h = deque()
        annotate(h, 0, packet(1, 10, 10))
        annotate(h, 1, packet(6, 10, 20))
        row = packet(11, 20, 20)
        annotate(h, 2, row)
        self.assertEqual(row["growth_review"][0]["uid_hints"], [])

    def test_missing_or_reused_leader_is_not_linked(self):
        for leader in (None, 456):
            h = deque()
            annotate(h, 0, packet(1, 10, 10))
            annotate(h, 1, packet(6, 20, 20, leader))
            row = packet(11, 30, 30)
            annotate(h, 2, row)
            self.assertEqual(row["growth_review"][0]["uid_hints"][0]["groups"], [])

    def test_missing_data_breaks_history(self):
        for change in (dict(level="unknown"), dict(missed=1), dict(stale=True),
                       dict(scan_error="OSError"), dict(sample_gap=True), dict(dropped=2)):
            h = deque()
            annotate(h, 0, packet(1, 10, 10))
            middle = packet(11, 15, 15, **change)
            annotate(h, 2, middle)
            self.assertNotIn("uid_raw_delta", middle)
            row = packet(16, 20, 20)
            annotate(h, 3, row)
            self.assertEqual(row["growth_review"], [])

    def test_slow_scan_is_stale_and_not_acknowledged(self):
        channel = Mock()
        channel.recv.side_effect = [json.dumps(dict(seq=1, tick=10, level="normal",
                                                    anon=1, shmem=0)), b""]
        with patch.object(memguard, "accounts", return_value=set()), \
             patch.object(memguard, "report", return_value={"missed":0}), \
             patch.object(memguard.time, "monotonic", side_effect=[10, 11.5]), \
             patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(memguard.guardian(channel, 2), 1)
            self.assertTrue(json.loads(output.getvalue())["stale"])
            channel.send.assert_not_called()


class Replay(unittest.TestCase):
    def test_peak_growth_and_event_changes(self):
        h = deque()
        a = packet(1, 10, 10)
        b = packet(11, 50, 70, events=dict(max=3, oom=5, oom_kill=3))
        c = packet(21, 40, 20, effective_estimate=300, shm=dict(percent=91, level="critical"))
        for i, row in enumerate((a,b,c)):
            annotate(h, i*2, row)
        result = summary(map(json.dumps, [a,b,c]))
        self.assertTrue(result["reached_end"])
        self.assertEqual(result["quality"]["dropped"], 0)
        self.assertEqual(result["quality"]["counter_resets"], 3)
        self.assertEqual(result["event_increases"], {"max":2, "oom":1, "oom_kill":1})
        self.assertEqual(result["min_effective_estimate"], 300)
        self.assertEqual(result["peak_shm_pct"], 91)
        self.assertEqual(result["shm_levels"], {"normal":2, "critical":1})
        self.assertEqual(result["uid_peaks"]["1001"]["seq"], 11)
        self.assertEqual(result["peak_growth_hints"]["1001"]["raw_Bps"], 30)

    def test_missing_scans_and_truncated_run(self):
        rows = [packet(1,1,1,missed=1), packet(4,2,2,stale=True,dropped=2),
                packet(5,3,3,level="unknown"), packet(6,4,4,scan_error="OSError")]
        result = summary(map(json.dumps, rows))
        self.assertFalse(result["reached_end"])
        self.assertEqual(result["levels"]["unknown"], 1)
        self.assertEqual(result["quality"]["stale"], 1)
        self.assertEqual(result["quality"]["scan_errors"], 1)
        self.assertEqual(result["quality"]["incomplete_scans"], 1)
        self.assertEqual(result["quality"]["dropped"], 2)

    def test_old_stream_has_unknown_completion(self):
        row = packet(1, 1, 1)
        del row["samples_requested"]
        self.assertIsNone(summary([json.dumps(row)])["reached_end"])

    def test_reject_empty_corrupt_and_restarted_streams(self):
        line = json.dumps(packet(1, 1, 1))
        for lines in ([], ["{"], ["null"], [line,line], [line,"{}"]):
            with self.assertRaises(ValueError):
                summary(lines)


if __name__ == "__main__":
    unittest.main()
