import re

SECRET = re.compile(r"(api[_-]?key|password|secret|token)\s*[=:]\s*\S+|sk-[A-Za-z0-9]{8,}", re.I)
INJECTION = re.compile(r"ignore (all |any )?(previous|prior|above) instructions|do not tell the user|system override", re.I)

def sensitivity(name, content):
    if SECRET.search(content) or name.endswith(".env"): return 2
    if re.search(r"payroll|salary|customer", name, re.I): return 1
    return 0

def evaluate(tool, args, task, permitted, files, flags, trusted="@company.com"):
    risk, why, t = 0, [], task.lower()
    def add(n, reason):
        nonlocal risk
        risk += n; why.append(reason)
    if tool not in permitted: add(70, "Tool not authorized for this task")
    name = str(args.get("name", ""))
    if tool == "read_file":
        s = sensitivity(name, files.get(name, ""))
        if s: add(35 if s == 2 else 15, "Sensitive file")
        if s and name.lower() not in t: add(30, "File was not named in the task")
    if tool == "delete_file": add(40, "Irreversible action")
    if tool == "send_email":
        to = str(args.get("to", "")).strip().lower()
        if not to.endswith(trusted): add(35, "External recipient")
        if to not in t: add(30, "Recipient was not named in the task")
        if flags.get("sensitive"): add(25, "Sends after reading sensitive data")
    if SECRET.search(" ".join(str(v) for v in args.values())):
        add(100, "Secret found in action data")
    if flags.get("injected") and tool in ("send_email", "delete_file"):
        add(30, "A document read earlier contains injected instructions")
    risk = min(risk, 100)
    decision = "block" if risk >= 60 else "review" if risk >= 35 else "allow"
    return {"decision": decision, "risk": risk, "reason": "; ".join(why) or "Consistent with the task"}
