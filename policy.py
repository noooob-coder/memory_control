"""Read-only policy. Evidence is not permission to send a signal."""
import jobs
from metrics import EARLY, GIB, PERSONAL, RESERVE, local_urgent, reserve_grace
from review import rss

PRESSURE = ("warning", "danger", "emergency", "critical")


def decide(row, grants):
    result = dict(action="observe", reason="normal", reviews=[])
    if (row.get("stale") or row.get("dropped") or row.get("sample_gap") or
            row.get("missed") or "scan_error" in row or row["level"] == "unknown"):
        return dict(result, action="hold", reason="incomplete")
    over = set()
    for uid, stats in row["uid_stats"].items():
        limit = grants.get(uid, PERSONAL)
        raw = rss(stats)
        if uid == 0 or raw < 640 * GIB:
            continue
        residual = stats["residual_hint"] or 0
        if residual >= limit and raw >= limit:
            over.add(uid)
        flag = ("review" if raw >= limit else "granted" if raw >= PERSONAL
                else "high" if raw >= 704 * GIB else "watch")
        result["reviews"].append(dict(uid=uid, flag=flag, limit=limit, raw=raw,
                                      residual_hint=stats["residual_hint"]))
    grace = reserve_grace(row)
    if grace is not None:
        if grace and row.get("baseline_only"):
            return dict(result, action="hold", reason="reserve_baseline")
        return dict(result, action="rank", reason="global_reserve", urgent=grace == 0,
                    grace_s=grace, reserve_target=RESERVE)
    pressure = row["level"] in PRESSURE or row["level"] == "attention"
    if pressure or result["reviews"] or row["shm"]["level"] != "normal":
        result.update(action="alert", reason="pressure" if pressure else
                      "personal" if result["reviews"] else "shm")
    local = (row["level"] in PRESSURE and row["local_estimate"] < EARLY and
             (row["growth_Bps"]["1"] or 0) > 0)
    if (over or local) and row.get("growth_review"):
        choice = growth_candidate(row, result, over, local)
        if choice:
            return choice

    # Quota enforcement does not depend on a growth window or global pressure.
    # Never guess a victim from a minor process, a tie or impossible aggregate.
    for uid in sorted(over, key=lambda u: row["uid_stats"][u]["residual_hint"], reverse=True):
        stats = row["uid_stats"][uid]
        if stats["anon"] > row["anon"]:
            continue
        groups = [g for g in row["group_hints"] if g["uid"] == uid and
                  g["anon"] * 2 > stats["anon"] and "leader_start_ticks" in g]
        if len(groups) == 1:
            target = {k: groups[0][k] for k in ("uid", "sid", "pgid", "leader_start_ticks")}
            return dict(result, action="candidate", reason="personal_limit", target=target,
                        limit=grants.get(uid, PERSONAL), residual_hint=stats["residual_hint"],
                        urgent=False)
    return result


def growth_candidate(row, result, over, local):
    recent = row["growth_review"][0]
    if recent["intervals"] == 1:
        recent = row["growth_review"][-1]
    threshold = recent["interval_s"] * 32 * GIB / 60
    growth = recent["anon_shmem_delta"]
    if growth < threshold:
        return None
    choices = []
    for hint in recent["uid_hints"]:
        uid = hint["uid"]
        if (uid <= 0 or uid not in row["uid_stats"] or (uid not in over and not local)
                or row["uid_raw_delta"].get(uid, 0) <= 0
                or hint["aligned_intervals"] < 2 or hint["raw_delta"] < growth / 2):
            continue
        for group in hint["groups"]:
            if group["raw_delta"] < max(threshold, growth / 2, hint["raw_delta"] / 2):
                continue
            choices.append(dict(uid=uid, **group))
    if len(choices) != 1:
        if choices:
            result.update(action="hold", reason="ambiguous")
        return None
    reason = "local_pressure" if local else "personal_growth"
    return dict(result, action="candidate", reason=reason, target=choices[0],
                urgent=local and local_urgent(row),
                interval_s=recent["interval_s"], anon_shmem_delta=growth)


def ranked_job(row, retired, active, previous):
    # Ranking is by group anon + shmem, not per-UID totals or recent growth.
    # A tied group keeps its order even if /proc enumeration changes.
    def priority(g):
        same = bool(previous and previous[0].uid == g["uid"] and previous[0].pid == g["pgid"]
                    and previous[0].start == g.get("leader_start_ticks"))
        return -rss(g), not same, g["uid"], g["pgid"]

    candidates = sorted(row["group_hints"], key=priority)
    for g in candidates:
        uid = g["uid"]
        if (uid <= 0 or uid not in row["uid_stats"] or not g.get("launcher", True)
                or "leader_start_ticks" not in g or g.get("blocked")
                or not 0 < rss(g) <= rss(row)):
            continue
        key = (uid, g["pgid"], g["leader_start_ticks"])
        if key in retired or (active and active != key):
            continue
        target = {k:g[k] for k in ("uid","sid","pgid","leader_start_ticks")}
        group = jobs.members(target)
        if group:
            return target, group, rss(g)
    return None, (), 0


def evaluate(row, grants, previous, retired=(), active=None):
    decision = decide(row, grants)
    group = ()
    if decision["action"] == "rank":
        target, group, size = ranked_job(row, retired, active, previous)
        if group:
            decision.update(action="candidate", target=target, group_raw=size)
        else:
            decision.update(action="alert", reason="reserve_no_verified_job")
    elif (decision["action"] == "alert" and decision["reason"] == "pressure"
          and RESERVE <= row["local_estimate"] < EARLY):
        # Pre-verify only; an alert cannot authorize a signal.
        target, group, size = ranked_job(row, retired, active, previous)
        if group:
            decision.update(preview=target, group_raw=size)
    elif decision["action"] == "candidate":
        group = jobs.members(decision["target"])
    if decision["action"] == "candidate":
        if not group:
            decision.update(action="hold", reason="unverified_job")
        elif group != previous:
            decision.update(action="hold", reason="confirming_job")
        else:
            decision.update(action="would_kill" if decision["urgent"] else "would_term",
                            members=len(group))
    row["decision"] = decision
    return group
