"""Memory Guardian V2.1: foreground memory monitoring and opt-in job protection. JSON Lines on stdout."""
import argparse
from collections import deque
import json
import os
from pathlib import Path
import resource
import select
import socket
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import admin
import executor
from policy import evaluate
from metrics import PERSONAL, reserve_breached, sample, summarize
from review import annotate, summary
from users import accounts, quick_hints, report


def prepare_fds():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = 65536 if hard == resource.RLIM_INFINITY else min(hard, 65536)
    if soft != resource.RLIM_INFINITY and soft < target:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        except OSError as exc:
            print("NOFILE unchanged:", exc, file=sys.stderr)


def sampler(channel, samples, engine=None, diagnostics=None):
    if diagnostics is None:
        diagnostics = engine is None
    # Only an emergency with stale UID data may trigger a bounded proc scan.
    channel.setblocking(False)
    rows = deque(maxlen=55 if diagnostics else 2)
    last_ack = last_hint = float('-inf')
    pending = None
    for index in range(1, samples + 1):
        tick = time.monotonic()
        try:
            m = sample()
            gap = bool(rows and m["t"] - rows[-1]["t"] > 0.5)
            if gap:
                rows.clear()
            rows.append(m)
            reading = summarize(rows, diagnostics=diagnostics)
            if gap:
                reading["sample_gap"] = True
        except (OSError, KeyError, ValueError, StopIteration) as exc:
            rows.clear()
            reading = dict(level="unknown", error=type(exc).__name__)
        proposal = None
        while True:
            try:
                ack = channel.recv(65536)
            except BlockingIOError:
                break
            if not ack:
                return
            if len(ack) == 8:
                last_ack, = struct.unpack("d", ack)
                proposal = None
            elif engine is not None:
                proposal = json.loads(ack)
                last_ack = proposal["tick"]
        if engine is not None and pending is None:
            pending = engine.advance(proposal, reading)
        if pending is not None:
            reading["intervention"] = pending
        if (diagnostics and reading["level"] in ("emergency", "critical") and
                tick - max(last_ack, last_hint) > 1):
            last_hint = tick
            try:
                reading["fallback"] = quick_hints()
            except OSError as exc:
                reading["fallback_error"] = type(exc).__name__
        packet = dict(seq=index, sampled_at=time.time(), tick=tick, **reading)
        try:
            channel.send(json.dumps(packet).encode())
            pending = None
        except BlockingIOError:
            # No backlog on the sampling side; sequence gaps are reported by the reader.
            pass
        if index < samples:
            delay = max(0, tick + 0.2 - time.monotonic())
            if engine is None:
                time.sleep(delay)
            else:
                # Only actionable proposals wake the executor for an immediate fresh sample.
                select.select([channel], [], [], delay)


def guardian(channel, samples, mode="observe", leader=None):
    confirmed = ()
    allowed = accounts()
    next_scan = last = 0
    history = deque(maxlen=55)
    previous = None
    disarmed = False
    auto = mode == "auto"
    retired = set()
    last_request = resume_at = 0
    while True:
        raw = channel.recv(16384)
        if not raw:
            return 0 if last == samples else 1
        packet = json.loads(raw)
        seq = packet["seq"]
        dropped = seq - last - 1
        last = seq
        level = packet["level"]
        tick = packet.pop("tick")
        packet.update(mode=mode, dropped=dropped, samples_requested=samples)
        if leader and "intervention" in packet:
            event = packet["intervention"]
            executor.receipt(leader, event)
            disarmed = True
        if auto and leader and (disarmed or tick - last_request > 1):
            retired.add(executor.key(leader))
            leader = None
            last_request = 0
            confirmed = ()
            history.clear()
            resume_at = tick + 4
            disarmed = False
        age = time.monotonic() - tick
        if age > 1:
            history.clear()
            confirmed = ()
            packet.update(stale=True, age_s=round(age, 3))
            if mode != "observe":
                evaluate(packet, {}, ())
            print(json.dumps(packet), flush=True)
            previous = None
            if seq == samples:
                return 1
            continue
        if (tick >= next_scan or level != previous or seq == samples or dropped or
                "sample_gap" in packet or "fallback" in packet or "intervention" in packet):
            if "anon" in packet:
                try:
                    diagnostics = mode == "observe"
                    details = diagnostics or reserve_breached(packet)
                    stats = report(packet["anon"], allowed, details=details, diagnostics=diagnostics)
                    if not details and any((u["residual_hint"] or 0) >= PERSONAL
                                           for u in stats["uid_stats"].values()):
                        stats = report(packet["anon"], allowed, details=True, diagnostics=False)
                    packet.update(stats)
                    age = time.monotonic() - tick
                    if age > 1:
                        packet.update(stale=True, age_s=round(age, 3))
                except OSError as exc:
                    packet["scan_error"] = type(exc).__name__
            if mode == "observe":
                annotate(history, tick, packet)
            else:
                try:
                    limits = admin.limits() if any((u.get("residual_hint") or 0) >= PERSONAL
                                                   for u in packet.get("uid_stats",{}).values()) else {}
                    if auto:
                        active = executor.key(leader) if leader else None
                        confirmed = evaluate(packet, limits, confirmed, retired, active)
                    else:
                        confirmed = evaluate(packet, limits, confirmed)
                except admin.ERRORS:
                    confirmed = ()
                    packet["decision"] = dict(action="hold", reason="policy_unavailable")
            if seq < samples and "uid_stats" in packet and not packet["missed"] and not packet.get("stale"):
                proposal = None
                if (auto and not leader and confirmed and tick >= resume_at and
                        packet["decision"]["action"] == "would_kill" and
                        executor.key(confirmed[0]) not in retired):
                    leader = confirmed[0]
                if leader and not disarmed:
                    proposal = executor.request(leader, confirmed, packet, tick)
                    if proposal:
                        last_request = tick
                    elif auto and not last_request:
                        leader = None
                try:
                    if proposal or mode == "observe":
                        channel.send(proposal or struct.pack("d", tick), socket.MSG_DONTWAIT)
                except (BlockingIOError, BrokenPipeError, ConnectionResetError):
                    packet["ack_failed"] = True
            next_scan = tick + (2 if level == "normal" and not confirmed else 0.4)
            previous = level
            print(json.dumps(packet), flush=True)
            if seq == samples:
                return int(level == "unknown" or "scan_error" in packet or "stale" in packet)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    observe = commands.add_parser("observe", help="sample memory in the foreground")
    observe.add_argument("--samples", type=int, default=1, help="number of 200 ms samples")
    dry = commands.add_parser("dry-run", help="simulate policy; never signal")
    dry.add_argument("--samples", type=int, default=1)
    protect = commands.add_parser("protect", help="allow real signals for one approved job only")
    protect.add_argument("--leader", type=int, required=True, help="training launcher PID")
    protect.add_argument("--samples", type=int, required=True)
    auto = commands.add_parser("auto", help="real signals for confirmed non-root training jobs")
    auto.add_argument("--samples", type=int, required=True)
    commands.add_parser("summary", help="summarize one JSONL run from stdin")
    grant = commands.add_parser("grant")
    grant.add_argument("user")
    grant.add_argument("limit")
    grant.add_argument("--ttl", required=True)
    commands.add_parser("grants")
    commands.add_parser("revoke").add_argument("user")
    commands.add_parser("events").add_argument("user", nargs="?")
    args = parser.parse_args()
    if args.mode in ("grant", "grants", "revoke", "events"):
        try:
            print(json.dumps(admin.command(args)))
        except admin.ERRORS as exc:
            parser.error(str(exc))
        return 0
    if args.mode == "summary":
        try:
            result = summary(sys.stdin)
        except ValueError as exc:
            parser.error(str(exc))
        print(json.dumps(result))
        return int(result["reached_end"] is False or result["min_effective_estimate"] is None)
    if args.samples < 1:
        parser.error("--samples must be positive")
    prepare_fds()
    if args.mode in ("protect", "auto"):
        try:
            with executor.exclusive():
                if args.mode == "auto":
                    executor.preflight()
                    return run(args)
                return run(args, executor.enroll(args.leader))
        except admin.ERRORS + (StopIteration, IndexError) as exc:
            parser.error(str(exc))
    return run(args)


def run(args, leader=None):
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pid = os.fork()
    if pid == 0:
        reader.close()
        with writer:
            engine = executor.Executor(leader) if leader else None
            if args.mode == "auto":
                engine = executor.AutoExecutor()
            try:
                sampler(writer, args.samples, engine, diagnostics=args.mode == "observe")
            except (BrokenPipeError, ConnectionResetError, KeyboardInterrupt):
                return 1
            finally:
                if engine:
                    engine.close()
        return 0
    writer.close()
    try:
        with reader:
            status = guardian(reader, args.samples, args.mode, leader)
    finally:
        _, child = os.waitpid(pid, 0)
    return status or int(child != 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, BrokenPipeError):
        sys.exit(1)
