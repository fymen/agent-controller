"""Owner directives and untrusted clarifications for Issue intake."""
import re



COMMANDS = {"plan": "planning", "start": "ready", "approve": "approved"}
CONTROL = {"pause", "status", "cancel"}
AGENT = re.compile(r"<!--\s*(?:daily-issue-|agent-reply-|evolution-v1:)", re.I)


def parse(comment, owner):
    """Return a trusted verb and untrusted context, or a diagnostic only."""
    body = (comment.get("body") or "").strip()
    user = comment.get("user") or {}
    if (user.get("id") != owner or user.get("type") != "User"
            or comment.get("performed_via_github_app") or not body or AGENT.search(body)
            or not comment.get("created_at") or comment["created_at"] != comment.get("updated_at")
            or type(comment.get("id")) is not int or comment["id"] <= 0):
        return None, None
    if re.fullmatch(r"/agent approve-implementation [0-9a-f]{32}", body):
        return "approve-implementation", None
    if re.match(r"/agent\b", body, re.I):
        if re.search(r"/agent\b", body[6:], re.I):
            return "conflict", None
        match = re.fullmatch(r"/agent (plan|start|retry)(?:[ \t\r\n]+(.+))?", body, re.S)
        if match:
            return match[1], match[2]
        match = re.fullmatch(r"/agent (approve|pause|status|resume|cancel)", body)
        if match:
            return match[1], None
        return "invalid", None
    if body.startswith(("/", ">", "```", "<!--")):
        return None, None
    return "reply", comment["body"]


DIAGNOSTICS = {
    "invalid": "指令格式无效，本次未执行。请核对指令名称，批准和控制指令须单独发送且不能附加说明。",
    "conflict": "同一评论包含多条指令，本次未执行。请每次只发送一条指令。",
}


def kind(comment, owner):
    """Diagnostics are never executable commands."""
    verb, _ = parse(comment, owner)
    return None if verb in DIAGNOSTICS else verb
