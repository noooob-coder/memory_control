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
    if not row.get("growth_review") or not (over or pressure):
        return result
    recent = row["growth_review"][0]
    if recent["intervals"] == 1:
        recent = row["growth_review"][-1]
    # Require local pressure, not just a low host MemAvailable or dirty NFS pages.
    local = (pressure and row["local_estimate"] < 250 * GIB and
             (row["growth_Bps"]["1"] or 0) > 0)
    threshold = recent["interval_s"] * 32 * GIB / 60
    growth = recent["anon_shmem_delta"]
    if growth < threshold:
        return result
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
        return result
    target = choices[0]
    reason = "personal_growth" if target["uid"] in over else "local_pressure"
    return dict(result, action="candidate", reason=reason, target=target,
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
