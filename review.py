"""Observation-only growth evidence and streaming summaries, never action targets."""
from collections import Counter
import json
from typing import NamedTuple


class Snapshot(NamedTuple):
    tick: float
    total: int
    users: dict
    groups: dict


def rss(row):
    return row["anon"] + row["shmem"]


def annotate(history, tick, packet):
    """Keep adjacent deltas and compare the nearest and oldest 2–10 s baselines."""
    if packet.get("dropped") or packet.get("sample_gap"):
        history.clear()
    if (packet["level"] == "unknown" or packet.get("missed") or
            "scan_error" in packet or packet.get("stale")):
        history.clear()
        return
    users = {uid: rss(s) for uid, s in packet["uid_stats"].items()}
    groups = {(s["uid"], s["sid"], s["pgid"], s["leader_start_ticks"]): rss(s)
              for s in packet["group_hints"] if "leader_start_ticks" in s}
    while history and tick - history[0].tick > 10:
        history.popleft()
    packet["baseline_only"] = not history
    if history:
        previous, _, prior, _ = history[-1]
        packet["uid_delta_interval_s"] = round(tick - previous, 4)
        packet["uid_raw_delta"] = {u: users.get(u, 0) - prior.get(u, 0)
                                   for u in users.keys() | prior.keys()}
    history.append(Snapshot(tick, rss(packet), users, groups))
    windows = packet["growth_review"] = []
    for i in range(len(history) - 2, -1, -1):
        if tick - history[i].tick >= 2:
            rows = list(history)
            windows.append(window(rows[i:]))
            if i:
                windows.append(window(rows))
            break


def window(rows):
    """Rank coincident increases only; raw RSS can count the same page many times."""
    start, base, old, first_groups = rows[0]
    end, total, users, groups = rows[-1]
    result = dict(interval_s=round(end - start, 4), intervals=len(rows) - 1,
                  anon_shmem_delta=total - base, uid_hints=[])
    if total <= base:
        return result
    for uid, value in users.items():
        delta = value - old.get(uid, 0)
        if delta <= 0:
            continue
        aligned = sum(b.total > a.total and b.users.get(uid, 0) > a.users.get(uid, 0)
                      for a, b in zip(rows, rows[1:]))
        if not aligned:
            continue
        # Never link an orphan or a reused PGID across a missing leader snapshot.
        hints = []
        for key, amount in groups.items():
            if key[0] != uid or not all(key in row.groups for row in rows):
                continue
            growth = amount - first_groups[key]
            if growth > 0:
                hints.append(dict(sid=key[1], pgid=key[2], leader_start_ticks=key[3],
                                  raw_delta=growth))
        hints.sort(key=lambda g: g["raw_delta"], reverse=True)
        result["uid_hints"].append(dict(uid=uid, raw_delta=delta,
                                        aligned_intervals=aligned, groups=hints))
    result["uid_hints"].sort(key=lambda u: u["raw_delta"], reverse=True)
    return result


def summary(lines):
    """Read one foreground run. Sequence gaps alone are normal between UID scans."""
    interventions = Counter()
    decisions = Counter()
    levels = Counter()
    shm_levels = Counter()
    quality = Counter()
    peaks = {}
    fastest = {}
    last = 0
    requested = previous = minimum = shm_peak = None
    changes = Counter()
    for index, line in enumerate(lines, 1):
        try:
            row = json.loads(line)
            if row["mode"] not in ("observe", "dry-run", "protect", "auto") or type(row["seq"]) is not int or row["seq"] <= last:
                raise ValueError
            last = row["seq"]
            if index == 1:
                requested = row.get("samples_requested")
            if requested != row.get("samples_requested") or (requested and last > requested):
                raise ValueError
            if row["mode"] != "observe":
                decisions[row["decision"]["action"]] += 1
            if "intervention" in row:
                event = row["intervention"]
                interventions[event["signal"]] += event["sent"]
                if event["status"] != "sent":
                    quality["blocked_interventions"] += 1
            quality["ack_failed"] += int(row.get("ack_failed",False))
            quality["dropped"] += row["dropped"]
            if row.get("stale"):
                quality["stale"] += 1
                continue
            level = row["level"]
            levels[level] += 1
            quality["sample_gaps"] += int(row.get("sample_gap", False))
            if level == "unknown":
                continue
            free = row["effective_estimate"]
            minimum = free if minimum is None else min(free, minimum)
            events = row["events"]
            if previous is not None:
                for name in ("max", "oom", "oom_kill"):
                    delta = events[name] - previous[name]
                    if delta < 0:
                        quality["counter_resets"] += 1
                    else:
                        changes[name] += delta
            previous = events
            if "scan_error" in row:
                quality["scan_errors"] += 1
                continue
            quality["incomplete_scans"] += int(row["missed"] > 0)
            shm_levels[row["shm"]["level"]] += 1
            pct = row["shm"]["percent"]
            shm_peak = pct if shm_peak is None else max(shm_peak, pct)
            for sample in row.get("growth_review", []):
                interval = sample["interval_s"]
                if not 2 <= interval <= 10:
                    raise ValueError
                for hint in sample["uid_hints"]:
                    uid = str(hint["uid"])
                    rate = round(hint["raw_delta"] / interval)
                    if uid not in fastest or rate > fastest[uid]["raw_Bps"]:
                        fastest[uid] = dict(seq=last, raw_Bps=rate, interval_s=interval,
                                            aligned=hint["aligned_intervals"],
                                            intervals=sample["intervals"])
            for uid, stats in row["uid_stats"].items():
                value = rss(stats)
                if uid not in peaks or value > peaks[uid]["raw_peak"]:
                    peaks[uid] = dict(raw_peak=value, seq=last, flag=stats["raw_flag"],
                                      residual_at_peak=stats["residual_hint"])
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
            raise ValueError(f"invalid observe record at line {index}") from exc
    if not last:
        raise ValueError("empty observe stream")
    return dict(decisions=decisions, interventions=interventions, last_seq=last,
                samples_requested=requested,
                reached_end=None if requested is None else last == requested,
                levels=levels, shm_levels=shm_levels, quality=quality, event_increases=changes,
                min_effective_estimate=minimum, peak_shm_pct=shm_peak,
                uid_peaks=peaks, peak_growth_hints=fastest)
