"""Safety gates, time progression and real Linux pidfds on isolated test children."""
from contextlib import ExitStack
import json
import io
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import Mock, patch, call

sys.path.insert(0, str(Path(__file__).resolve().parent))
import admin
import executor as ex
import jobs
import memguard
from metrics import GIB
from test_policy import LEADER, WORKER


def reading(level="danger"):
    return dict(level=level, limit=2008*GIB, local_estimate=(50 if level=="emergency" else 100)*GIB,
                local_tte_s=2 if level=="critical" else None)


def proposal(group, now, urgent=False):
    row = dict(seq=101, level="emergency" if urgent else "danger",
               effective_estimate=100*GIB, decision=dict(reason="local_pressure",
               action="would_kill" if urgent else "would_term"))
    return json.loads(ex.request(group[0], group, row, now))


class Engine(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.clock = stack.enter_context(patch.object(time, "monotonic", return_value=10))
        self.open = stack.enter_context(patch.object(os, "pidfd_open", side_effect=[800,801]))
        self.close = stack.enter_context(patch.object(os, "close"))
        self.send = stack.enter_context(patch.object(signal, "pidfd_send_signal"))
        self.audit = stack.enter_context(patch.object(admin, "record"))
        self.group = (LEADER, WORKER)
        self.members = stack.enter_context(patch.object(jobs,"members",return_value=self.group))
        self.inspect = stack.enter_context(patch.object(jobs,"inspect",
            side_effect=lambda pid:(LEADER if pid==80 else WORKER, b"S")))
        self.engine = ex.Executor(LEADER)
        self.addCleanup(self.engine.close)

    def step(self, t, urgent=False):
        self.clock.return_value = t
        return self.engine.advance(proposal(self.group, t, urgent),
                                   reading("critical" if urgent else "danger"))

    def reserve(self, now, free, urgent=False):
        self.clock.return_value = now
        msg = proposal(self.group,now,urgent)
        msg["info"]["reason"] = "global_reserve"
        current = dict(reading(), local_estimate=free*GIB, effective_estimate=free*GIB)
        return self.engine.advance(msg,current)

    def test_reserve_rechecks_before_kill(self):
        self.assertIsNone(self.reserve(10,128))
        self.assertIsNone(self.reserve(10,64,True))
        self.open.assert_not_called()
        self.assertEqual(self.reserve(10,127)["signal"],"SIGTERM")
        self.assertIsNone(self.reserve(10.6,100))
        self.assertIsNone(self.reserve(11,128))
        self.assertEqual(self.send.call_count,2)

    def test_reserve_shortens_deadline(self):
        self.assertEqual(self.reserve(10,100)["signal"],"SIGTERM")
        self.assertIsNone(self.reserve(10.6,70))
        self.assertEqual(self.reserve(10.8,63,True)["signal"],"SIGKILL")
        self.assertEqual(self.open.call_count,2)

    def test_reserve_grace_one_second(self):
        self.assertEqual(self.reserve(10,88)["signal"],"SIGTERM")
        self.assertIsNone(self.reserve(10.99,88))
        self.assertEqual(self.reserve(11,88)["signal"],"SIGKILL")

    def test_recheck_local_tte_above_reserve(self):
        msg = proposal(self.group,10,True)
        msg["info"]["reason"] = "global_reserve"
        current = dict(reading("critical"), local_estimate=300*GIB,
                       effective_estimate=20*GIB, local_tte_s=3.1)
        self.assertIsNone(self.engine.advance(msg,current))
        self.open.assert_not_called()
        current["local_tte_s"] = 3
        self.assertEqual(self.engine.advance(msg,current)["signal"],"SIGKILL")

    def test_deadline_reuses_handles(self):
        self.assertEqual(self.step(10)["sent"], 2)
        for t in (10.8, 11.6, 12.4, 12.999):
            self.assertIsNone(self.step(t))
        self.assertEqual(self.step(13)["signal"], "SIGKILL")
        self.assertEqual(self.open.call_count, 2)
        self.assertEqual(self.send.call_args_list, [call(fd,sig) for sig in
                         (signal.SIGTERM,signal.SIGKILL) for fd in (800,801)])
        self.assertEqual(self.close.call_args_list, [call(800),call(801)])
        self.assertIsNone(self.step(13.1,True))

    def test_auto_disarms_and_rechecks_next_job(self):
        engine = ex.AutoExecutor()
        self.addCleanup(engine.close)
        first = proposal(self.group,10,True)
        self.assertEqual(engine.advance(first,reading("critical"))["sent"],2)
        self.clock.return_value = 10.2
        self.assertIsNone(engine.advance(None,reading()))
        self.clock.return_value = 15
        self.assertIsNone(engine.advance(proposal(self.group,15,True),reading("critical")))
        next_job = (LEADER._replace(pid=90,pgid=90,uid=3,start=701),)
        self.members.return_value = next_job
        self.inspect.side_effect = lambda pid:(next_job[0],b"S")
        self.open.side_effect = [802]
        self.assertEqual(engine.advance(proposal(next_job,15,True),reading("critical"))["sent"],1)
        self.assertEqual(self.send.call_count,3)

    def test_auto_root_and_untrusted_launchers(self):
        engine = ex.AutoExecutor()
        self.addCleanup(engine.close)
        for index, new in ((3,0),(0,1),(6,"sshd"),(6,"node"),(6,"bash")):
            msg = proposal(self.group,10,True)
            msg["members"][0][index] = new
            self.assertIsNone(engine.advance(msg,reading("critical")))
        self.send.assert_not_called()
        self.open.assert_not_called()

    def test_auto_renewal_and_expiry(self):
        engine = ex.AutoExecutor()
        self.addCleanup(engine.close)
        self.assertEqual(engine.advance(proposal(self.group,10),reading())["signal"],"SIGTERM")
        self.clock.return_value=12
        self.assertIsNone(engine.advance(proposal(self.group,12,True),reading("critical")))
        self.assertEqual(self.send.call_count,2)
        self.assertEqual(self.close.call_count,2)

    def test_immediate_upgrade(self):
        self.step(10)
        self.assertEqual(self.step(10.2, True)["signal"], "SIGKILL")
        self.assertEqual(self.open.call_count, 2)

    def test_confirmation_timeout_disarms(self):
        self.step(10)
        self.assertIsNone(self.step(11.1, True))
        self.assertTrue(self.engine.finished)
        self.assertEqual(self.send.call_count, 2)
        self.assertEqual(self.close.call_count, 2)

    def test_stale_recovered_pressure_capacity_and_gap(self):
        for state in (reading("normal"),reading("unknown"),dict(reading(),limit=999),
                      dict(reading(),local_estimate=500*GIB),
                      dict(reading(),sample_gap=True)):
            self.assertIsNone(self.engine.advance(proposal(self.group,10), state))
        stale = proposal(self.group,10)
        stale["tick"] = 8
        self.assertIsNone(self.engine.advance(stale, reading()))
        row = dict(decision=dict(action="would_term"))
        self.assertIsNone(ex.request(LEADER,self.group,row,8))
        self.assertIsNone(self.engine.advance(proposal(self.group,10,True), reading()))
        self.open.assert_not_called()
        self.send.assert_not_called()

    def test_enrollment_mismatch(self):
        self.engine.leader = LEADER._replace(start=105)
        self.assertIsNone(self.step(10))
        self.open.assert_not_called()
        self.send.assert_not_called()

    def test_changed_identity_after_pin(self):
        def changed(pid):
            self.assertEqual(self.open.call_count,2)
            return LEADER._replace(start=999), b"S"
        self.inspect.side_effect = changed
        self.assertEqual(self.step(10)["sent"], 0)
        self.send.assert_not_called()
        self.assertEqual(self.close.call_count,2)

    def test_tree_change_or_pid_reuse(self):
        self.members.return_value = (LEADER,)
        self.assertEqual(self.step(10)["status"], "blocked")
        self.send.assert_not_called()
        self.assertEqual(self.close.call_count,2)

    def test_fd_exhaustion(self):
        self.open.side_effect = [800,OSError(24,"too many fds")]
        self.assertEqual(self.step(10)["status"],"blocked")
        self.close.assert_called_once_with(800)
        self.send.assert_not_called()

    def test_signal_denied(self):
        self.send.side_effect = PermissionError
        self.assertEqual(self.step(10, True)["status"],"blocked")
        self.assertEqual(self.close.call_count,2)
        self.assertTrue(self.engine.finished)

    def test_blocked_and_zombie(self):
        for state in (b"D",b"Z",b"T"):
            self.inspect.side_effect = None
            self.inspect.return_value = LEADER, state
            self.open.side_effect = [800,801]
            self.engine = ex.Executor(LEADER)
            self.assertEqual(self.step(10, True)["sent"],0)
            self.assertIsNone(self.step(10.2, True))
        self.send.assert_not_called()

    def test_no_other_user_or_pid_one(self):
        for member in (WORKER._replace(uid=0), WORKER._replace(uid=1002),WORKER._replace(pid=1)):
            self.open.side_effect = [800,801]
            self.engine = ex.Executor(LEADER)
            self.group = (LEADER,member)
            self.assertEqual(self.step(10,True)["sent"],0)
        self.send.assert_not_called()

    def test_audit_required(self):
        self.audit.side_effect = PermissionError
        with self.assertRaises(PermissionError):
            self.step(10)
        self.open.assert_not_called()
        self.send.assert_not_called()

    def test_socket_roundtrip(self):
        a,b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with a,b,patch.object(memguard, "sample", return_value={"t":10}), \
                patch.object(memguard, "summarize",return_value=reading("emergency")):
            b.send(json.dumps(proposal(self.group,10,True)).encode())
            memguard.sampler(a, 1, self.engine)
            result = json.loads(b.recv(16384))["intervention"]
            self.assertEqual(result["signal"],"SIGKILL")
            self.assertEqual(result["sent"],2)
            with patch.object(admin,"notify") as notify:
                ex.receipt(LEADER,result)
                notify.assert_called_once_with(LEADER.uid, LEADER.tty, LEADER.pid)

    def test_attention_accelerates_uid_scans_without_signals(self):
        chan = Mock()
        chan.recv.side_effect = [json.dumps(dict(anon=5, shmem=0, tick=10+i/5, seq=i+1,
            level="attention", effective_estimate=220*GIB, local_estimate=220*GIB,
            growth_Bps={"1":0})) for i in range(6)]
        self.clock.side_effect = [t for i in range(6) for t in (10+i/5,10+i/5)]
        report = dict(uid_stats={},missed=0,group_hints=[],shm=dict(level="normal"))
        with patch.object(memguard,"report",return_value=report) as scan, \
             patch.object(admin,"limits",return_value={}), patch("sys.stdout",new_callable=io.StringIO):
            self.assertEqual(memguard.guardian(chan,6,"auto"),0)
            self.assertGreater(scan.call_count,2)
            self.assertTrue(all(len(c.args[0]) == 8 for c in chan.send.call_args_list))
        self.audit.assert_not_called()

    def test_guardian_authorization_only_for_matching_leader(self):
        for leader, expected in [(LEADER,True),(LEADER._replace(start=11),False),(None,False)]:
            chan = Mock()
            chan.recv.side_effect = [json.dumps(dict(anon=5, shmem=0, tick=10, seq=i,
                level="danger", effective_estimate=100*GIB)) for i in (1,2)]
            def verified(packet, limits, prior):
                packet["decision"] = dict(action="would_term",reason="local_pressure")
                return self.group
            with patch.object(memguard, "evaluate",side_effect=verified), \
                 patch.object(memguard, "accounts",return_value={1001}), \
                 patch.object(memguard, "report",return_value=dict(uid_stats={},missed=0,group_hints=[])), \
                 patch.object(admin, "limits",return_value={}), patch("sys.stdout",new_callable=io.StringIO):
                mode = "protect" if leader else "dry-run"
                self.assertEqual(memguard.guardian(chan,2,mode,leader),0)
                msg = chan.send.call_args.args[0]
                self.assertEqual(len(msg)>8,expected)
                if expected:
                    self.assertEqual(json.loads(msg)["info"]["pgid"],LEADER.pid)
        self.send.assert_not_called()

    def test_nonprotect_never_acts_on_proposal(self):
        a,b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with a,b,patch.object(memguard,"sample",return_value={"t":10}), \
                patch.object(memguard,"summarize",return_value=reading()):
            b.send(json.dumps(proposal(self.group,10,True)).encode())
            memguard.sampler(a,1)
            self.assertNotIn("intervention",json.loads(b.recv(16384)))
            self.send.assert_not_called()


@unittest.skipUnless(os.geteuid()==0 and hasattr(os,"pidfd_open"), "Linux root pidfd test")
class Isolated(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(admin,"BASE",directory/"db"))
        stack.enter_context(patch.object(ex,"LOCK",directory/"lock"))

    def test_exclusive_release(self):
        with ex.exclusive():
            with self.assertRaises(BlockingIOError):
                with ex.exclusive():
                    self.fail("second executor started")
        with ex.exclusive():
            pass

    def test_reject_init(self):
        with self.assertRaises(ValueError):
            ex.enroll(1)

    def child(self, ignore):
        # No GPU, network, workload or real login. Test only our new session leader.
        code = ("import signal,time; " +
                ("signal.signal(signal.SIGTERM,signal.SIG_IGN); " if ignore else "") +
                "print('ready',flush=True); time.sleep(12)")
        p = subprocess.Popen([sys.executable,"-IBS","-c",code], user=65534, group=65534,
                             extra_groups=[], start_new_session=True, cwd="/",
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        self.addCleanup(p.stdout.close)
        def cleanup():
            if p.poll() is None:
                p.kill()
            p.wait(timeout=2)
        self.addCleanup(cleanup)
        self.assertEqual(p.stdout.readline(), b"ready\n")
        leader, _ = jobs.inspect(p.pid)
        self.assertEqual((leader.pid,leader.ppid,leader.sid,leader.pgid,leader.uid),
                         (p.pid,os.getpid(),p.pid,p.pid,65534))
        # Permit only the test child's interpreter as a launcher within this test.
        launchers = patch.object(jobs,"LAUNCHERS",{leader.name})
        workers = patch.object(jobs,"WORKERS",{leader.name})
        for item in (launchers,workers):
            item.start()
            self.addCleanup(item.stop)
        self.assertEqual(jobs.members(ex.identity(leader)),(leader,))
        engine = ex.Executor(leader)
        self.addCleanup(engine.close)
        return p,engine

    def test_real_term(self):
        p,engine = self.child(False)
        event = engine.advance(proposal((engine.leader,),time.monotonic()),reading())
        self.assertEqual(event["sent"],1)
        self.assertEqual(p.wait(timeout=2),-signal.SIGTERM)
        engine.close()
        self.assertFalse(engine.fds)

    def test_real_urgent(self):
        p,engine = self.child(True)
        event = engine.advance(proposal((engine.leader,),time.monotonic(),True),reading("critical"))
        self.assertEqual(event["sent"],1)
        self.assertEqual(p.wait(timeout=2),-signal.SIGKILL)
        self.assertFalse(engine.fds)

    def test_real_three_second_upgrade(self):
        p,engine = self.child(True)
        def renew():
            return engine.advance(proposal((engine.leader,),time.monotonic()),reading())
        self.assertEqual(renew()["signal"],"SIGTERM")
        pinned = engine.fds[engine.leader]
        result = None
        while time.monotonic() <= engine.deadline + 1:
            self.assertIsNone(p.poll())
            self.assertEqual(engine.fds[engine.leader],pinned)
            time.sleep(0.25)
            result = renew()
            if result:
                break
        self.assertIsNotNone(result)
        self.assertGreaterEqual(time.monotonic(),engine.deadline)
        self.assertEqual(p.wait(timeout=2),-signal.SIGKILL)
        self.assertFalse(engine.fds)
        with self.assertRaises(OSError):
            os.fstat(pinned)

    def test_auto_socket_policy_and_real_child_only(self):
        self.run_auto_child(False)

    def test_real_quota_term_led_upgrade_no_pressure(self):
        self.run_auto_child(True)

    def test_real_static_reserve_while_individual_under_limit(self):
        self.run_auto_child(False, reserve=True)

    def run_auto_child(self, quota, reserve=False):
        # Replace memory readings only. Use the control channel, real procfs,
        # audit, identity checks and pidfd delivery for this isolated child.
        p, manual = self.child(True)
        m = manual.leader
        engine = ex.AutoExecutor()
        self.addCleanup(engine.close)
        def snapshot():
            current = round((time.monotonic()-start)*10*GIB)
            if quota:
                current = -900*GIB
            if reserve:
                current = 8*GIB
            elif not quota:
                current += 50*GIB
            return dict(t=time.monotonic(),limit=2008*GIB, current=1900*GIB+current,
                        host_available=1000*GIB,anon=1800*GIB+current,shmem=0,
                        file=0,file_dirty=0,file_writeback=0,active_file=0,inactive_file=0,
                        kernel_stack=0,pagetables=0,sock=0,slab_unreclaimable=0,
                        events={},psi=dict(some=0,full=0))
        def report(total, allowed):
            self.assertIn(m.uid,allowed)
            raw = 800*GIB if quota else total-1500*GIB
            return dict(uid_stats={m.uid:dict(anon=raw,shmem=0,residual_hint=raw)},
                        group_hints=[dict(uid=m.uid,sid=m.sid,pgid=p.pid,
                                          leader_start_ticks=m.start,anon=raw,shmem=0)],
                        missed=0,shm=dict(level="normal"))
        a,b = socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        start = time.monotonic()
        with patch.object(memguard,"sample",snapshot), patch.object(memguard,"report",report), \
             patch("sys.stdout",new_callable=io.StringIO) as out, \
             ThreadPoolExecutor(1) as pool, a,b:
            b.settimeout(6)
            count = 30 if quota else 23
            future = pool.submit(memguard.sampler,a,count,engine)
            self.assertEqual(memguard.guardian(b,count,"auto"),0)
            future.result(timeout=5)
        self.assertEqual(p.wait(timeout=2),-signal.SIGKILL)
        events = [json.loads(x)["intervention"] for x in out.getvalue().splitlines()
                  if '"intervention"' in x]
        if quota:
            self.assertEqual([e["signal"] for e in events],["SIGTERM","SIGKILL"])
            self.assertTrue(all(e["reason"]=="personal_limit" and e["level"]=="normal"
                                and e["limit"]==768*GIB for e in events))
        if reserve:
            self.assertEqual([e["signal"] for e in events],["SIGTERM","SIGKILL"])
            self.assertTrue(all(e["reason"]=="global_reserve" and e["grace_s"]==1
                                and e["group_raw"]<768*GIB for e in events))
        self.assertEqual([(e["pgid"],e["sent"]) for e in events],[(p.pid,1)]*(2 if quota or reserve else 1))
        self.assertEqual(admin.events(m.uid)[0]["kind"],"result")
