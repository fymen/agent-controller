"""Independent Issue dimensions. Never derive authority from progress labels."""

TASKS = {"task:plan", "task:implement"}
AUTH = "auth:approved"
PAUSE = "control:paused"
STAGES = ("review", "blocked", "waiting", "working", "queued")
STATUS = {"status:" + s for s in STAGES}
WAKE = TASKS | {AUTH, PAUSE}
PRIORITIES = {"priority:high", "priority:normal", "priority:low"}


def names(issue):
    return {l["name"] for l in issue["labels"]["nodes"]}


def conflict(labels):
    if any(s.startswith("agent:") for s in labels):
        return "旧标签已停用，请移除 agent 系列标签并重新选择任务"
    if len(labels & TASKS) > 1:
        return "执行意图冲突，请在 task:plan 和 task:implement 中仅保留一个"
    if any(s.startswith(("task:", "auth:", "control:")) and s not in WAKE for s in labels):
        return "存在未知授权或控制标签，请核对后移除"
    if AUTH in labels and "task:implement" not in labels:
        return "授权缺少实施意图，请移除 auth:approved 或选择 task:implement"
    return None


def priority(labels):
    values = {s for s in labels if s.startswith("priority:")}
    return next(iter(values))[9:] if len(values) == 1 and values <= PRIORITIES else "normal"


def stage(labels):
    return next((s for s in STAGES if "status:" + s in labels), None)
