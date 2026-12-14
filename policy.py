"""Read-only policy. Evidence is not permission to send a signal."""
import jobs
from metrics import GIB, PERSONAL
from review import rss

PRESSURE = ("danger", "emergency", "critical")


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
    pressure = row["level"] in PRESSURE
    if pressure or result["reviews"] or row["shm"]["level"] != "normal":
        result.update(action="alert", reason="pressure" if pressure else
                      "personal" if result["reviews"] else "shm")
    local = (pressure and row["local_estimate"] < 250 * GIB and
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
                urgent=local and row["level"] in ("critical", "emergency"),
                interval_s=recent["interval_s"], anon_shmem_delta=growth)


def evaluate(row, grants, previous):
    decision = decide(row, grants)
    group = ()
    if decision["action"] == "candidate":
        group = jobs.members(decision["target"])
        if not group:
            decision.update(action="hold", reason="unverified_job")
        elif group != previous:
            decision.update(action="hold", reason="confirming_job")
        else:
            decision.update(action="would_kill" if decision["urgent"] else "would_term",
                            members=len(group))
    row["decision"] = decision
    return group
