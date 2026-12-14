"""Memory Guardian V2.1: foreground, observation only. JSON Lines on stdout."""
import argparse
from collections import deque
import json
import os
from pathlib import Path
import resource
import socket
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from metrics import sample, summarize
from users import accounts, quick_hints, report


def prepare_fds():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = 65536 if hard == resource.RLIM_INFINITY else min(hard, 65536)
    if soft != resource.RLIM_INFINITY and soft < target:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        except OSError as exc:
            print("NOFILE unchanged:", exc, file=sys.stderr)


def sampler(channel, samples):
    # Only an emergency with stale UID data may trigger a bounded proc scan.
    channel.setblocking(False)
    rows = deque(maxlen=55)
    last_ack = last_hint = float('-inf')
    for index in range(1, samples + 1):
        tick = time.monotonic()
        try:
            m = sample()
            if rows and m["t"] - rows[-1]["t"] > 0.5:
                rows.clear()
            rows.append(m)
            reading = summarize(rows)
        except (OSError, KeyError, ValueError, StopIteration) as exc:
            rows.clear()
            reading = dict(level="unknown", error=type(exc).__name__)
        while True:
            try:
                ack = channel.recv(8)
            except BlockingIOError:
                break
            if not ack:
                return
            last_ack, = struct.unpack("d", ack)
        if (reading["level"] in ("emergency", "critical") and
                tick - max(last_ack, last_hint) > 1):
            last_hint = tick
            try:
                reading["fallback"] = quick_hints()
            except OSError as exc:
                reading["fallback_error"] = type(exc).__name__
        packet = dict(seq=index, sampled_at=time.time(), tick=tick, **reading)
        try:
            channel.send(json.dumps(packet).encode())
        except BlockingIOError:
            # No backlog on the sampling side; sequence gaps are reported by the reader.
            pass
        if index < samples:
            time.sleep(max(0, tick + 0.2 - time.monotonic()))


def guardian(channel, samples):
    allowed = accounts()
    next_scan = last = 0
    prior_uids = {}
    prior_tick = None
    previous = None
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
        age = time.monotonic() - tick
        if age > 1:
            print(json.dumps(dict(seq=seq, mode="observe", stale=True,
                                  age_s=round(age, 3), dropped=dropped)), flush=True)
            previous = None
            if seq == samples:
                return 1
            continue
        if tick >= next_scan or level != previous or seq == samples or dropped or "fallback" in packet:
            if "anon" in packet:
                try:
                    packet.update(report(packet["anon"], allowed))
                    current = {u: s["anon"] + s["shmem"]
                               for u, s in packet["uid_stats"].items()}
                    if prior_tick is not None and not packet["missed"]:
                        packet["uid_delta_interval_s"] = round(tick - prior_tick, 4)
                        packet["uid_raw_delta"] = {u: current.get(u, 0) - prior_uids.get(u, 0)
                                                   for u in current.keys() | prior_uids.keys()}
                    prior_tick = None if packet["missed"] else tick
                    prior_uids = current
                    if seq < samples and not packet["missed"]:
                        try:
                            channel.send(struct.pack("d", tick), socket.MSG_DONTWAIT)
                        except (BlockingIOError, BrokenPipeError, ConnectionResetError):
                            pass
                except OSError as exc:
                    packet["scan_error"] = type(exc).__name__
            next_scan = tick + (2 if level in ("normal", "attention") else 0.4)
            previous = level
            print(json.dumps(dict(mode="observe", dropped=dropped, **packet)), flush=True)
            if seq == samples:
                return int(level == "unknown" or "scan_error" in packet)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["observe"])
    parser.add_argument("--samples", type=int, default=1, help="number of 200 ms samples")
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    prepare_fds()
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pid = os.fork()
    if pid == 0:
        reader.close()
        with writer:
            try:
                sampler(writer, args.samples)
            except (BrokenPipeError, ConnectionResetError, KeyboardInterrupt):
                return 1
        return 0
    writer.close()
    try:
        with reader:
            status = guardian(reader, args.samples)
    finally:
        _, child = os.waitpid(pid, 0)
    return status or int(child != 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, BrokenPipeError):
        sys.exit(1)
