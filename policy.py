"""Read-only policy. Evidence is not permission to send a signal."""
import jobs
from metrics import GIB, PERSONAL, RESERVE, reserve_breached
from review import rss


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
    if reserve_breached(row):
        return dict(result, action="rank", reason="global_reserve", reserve_target=RESERVE)
    pressure = row["level"] != "normal"
    if pressure or result["reviews"] or row.get("shm", {}).get("level", "normal") != "normal":
        result.update(action="alert", reason="pressure" if pressure else
                      "personal" if result["reviews"] else "shm")

    # Quota enforcement does not depend on a growth window or global pressure.
    # Only act when identified training groups dominate this user’s anonymous RSS.
    for uid in sorted(over, key=lambda u: row["uid_stats"][u]["residual_hint"], reverse=True):
        stats = row["uid_stats"][uid]
        if stats["anon"] > row["anon"]:
            continue
        groups = [g for g in row["group_hints"] if g["uid"] == uid and g.get("launcher", True)
                  and "leader_start_ticks" in g and not g.get("blocked")]
        if stats["anon"] / 2 < sum(g["anon"] for g in groups) <= stats["anon"]:
            largest = max(groups, key=lambda g: (g["anon"], -g["pgid"]))
            target = {k: largest[k] for k in ("uid", "sid", "pgid", "leader_start_ticks")}
            return dict(result, action="candidate", reason="personal_limit", target=target,
                        limit=grants.get(uid, PERSONAL), residual_hint=stats["residual_hint"])
    return result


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
    elif decision["action"] == "candidate":
        group = jobs.members(decision["target"])
    if decision["action"] == "candidate":
        if not group:
            decision.update(action="hold", reason="unverified_job")
        else:
            decision.update(action="would_kill", members=len(group))
    row["decision"] = decision
    return group
