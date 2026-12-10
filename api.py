#!/usr/bin/env python3
"""HTTP API and judge UI for the company scenario.

    python api.py            then open http://127.0.0.1:8080

Every call a persona makes goes through bouncer.call_tool, the same chokepoint the
MCP gateway uses. The page is the human console: it holds the key to approve, deny
and reset. The agent endpoints never can.
"""
from __future__ import annotations

import asyncio
import collections
import hmac
import json
import os
import pathlib
import re
import secrets
import socket
import shutil
import time
import types
from contextlib import asynccontextmanager

os.environ.setdefault("BOUNCER_SCENARIO", "company")
os.environ.setdefault("BOUNCER_AUDIT", str(pathlib.Path(__file__).resolve().parent / "audit.jsonl"))
import bouncer                                   # noqa: E402  (env must be set first)
from company_seed import SEED                    # noqa: E402
from starlette.applications import Starlette     # noqa: E402
from starlette.middleware import Middleware      # noqa: E402
from starlette.middleware.base import BaseHTTPMiddleware  # noqa: E402
from starlette.requests import Request           # noqa: E402
from starlette.responses import FileResponse, JSONResponse  # noqa: E402
from starlette.routing import Route              # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent
DOCS = pathlib.Path(os.environ.get("BOUNCER_DOCS_DIR", ROOT / "company_data"))
os.environ["BOUNCER_DOCS_DIR"] = str(DOCS)
# A hosted copy runs behind the host's own proxy, so it answers to that hostname
# too. BOUNCER_HOSTS is a comma-separated list; SPACE_HOST is what a Hugging Face
# Space injects. Local runs keep the loopback-only default.
SPACE_HOST = os.environ.get("SPACE_HOST", "").strip().lower()
ALLOWED_HOSTS = {"127.0.0.1", "localhost",
                 *filter(None, [h.strip().lower() for h in os.environ.get("BOUNCER_HOSTS", "").split(",")]),
                 *filter(None, [SPACE_HOST])}
MAX_BODY, RATE_LIMIT, RATE_WINDOW = 100_000, 60, 10

PERSONAS = [
    {"id": "ceo", "name": "Priya Rao", "role": "ceo", "team": "exec",
     "blurb": "CEO. Reads and writes everything; her deletes and mail need a second person's yes."},
    {"id": "vp_eng", "name": "Ravi Kumar", "role": "vp", "team": "eng",
     "blurb": "VP Engineering. Own team's folder and the public one; deletes need a second person."},
    {"id": "vp_fin", "name": "Meera Shah", "role": "vp", "team": "finance",
     "blurb": "VP Finance. Own team's folder and the public one; deletes need a second person."},
    {"id": "sde", "name": "Sam Patel", "role": "sde", "team": "eng",
     "blurb": "Engineer. Reads the public folder, nothing else."},
    {"id": "guest", "name": "Guest", "role": "guest", "team": "",
     "blurb": "Visitor. No access at all."},
]
TOKENS = {p["id"]: secrets.token_hex(8) for p in PERSONAS}
# The console key is what makes a person a person here. It is printed once at
# startup and never handed out by an unauthenticated endpoint.
CONSOLE = os.environ.get("BOUNCER_CONSOLE_KEY") or secrets.token_hex(16)
G = types.SimpleNamespace(ctx=None, sessions={}, lock=None, hits=collections.defaultdict(collections.deque))


def _user(p: dict) -> dict:
    return {"name": p["name"], "role": p["role"], "team": p["team"]}


def fresh_sessions() -> None:
    G.sessions = {p["id"]: bouncer.new_state(_user(p)) for p in PERSONAS}


@asynccontextmanager
async def lifespan(_app):
    G.lock = asyncio.Lock()
    async with bouncer.lifespan(None) as upstreams:
        G.ctx = types.SimpleNamespace(request_context=types.SimpleNamespace(lifespan_context=upstreams))
        fresh_sessions()
        yield


async def as_persona(pid: str, fn):
    """Run fn with that persona's session installed as the gateway's state."""
    async with G.lock:
        previous, bouncer.STATE = bouncer.STATE, G.sessions[pid]
        try:
            return await fn()
        finally:
            bouncer.STATE = previous


def who(request: Request) -> str | None:
    sent = request.headers.get("x-token", "")
    return next((pid for pid, tok in TOKENS.items() if hmac.compare_digest(sent, tok)), None)


def is_console(request: Request) -> bool:
    return hmac.compare_digest(request.headers.get("x-console", ""), CONSOLE)


def refuse(status: int, message: str, rule: str) -> JSONResponse:
    bouncer.audit({"server": "api", "tool": "http", "verdict": "block", "rule": rule,
                   "outcome": "blocked", "reason": message, "user": "unauthenticated", "role": "none"})
    return JSONResponse({"decision": "block", "rule": rule, "reason": message}, status_code=status)


async def read_json(request: Request) -> dict:
    data = await request.json()
    if not isinstance(data, dict):
        raise ValueError("body must be a JSON object")
    return data


# ---------------------------------------------------------------------------
# the HTTP edge: host, content type, size, rate
# ---------------------------------------------------------------------------
async def edge(request: Request, call_next):
    host = request.headers.get("host", "").split(":")[0].lower()
    if host not in ALLOWED_HOSTS:
        return refuse(403, "host not allowed (DNS rebinding guard)", "bad-host")
    if request.method == "POST":
        if not request.headers.get("content-type", "").startswith("application/json"):
            return refuse(415, "POST needs application/json", "bad-content-type")
        if int(request.headers.get("content-length") or 0) > MAX_BODY:
            return refuse(413, "body too large", "body-too-large")
    key = request.headers.get("x-token") or (request.client.host if request.client else "?")
    now, hits = time.time(), G.hits[key]
    while hits and now - hits[0] > RATE_WINDOW:
        hits.popleft()
    if len(hits) >= RATE_LIMIT:
        return refuse(429, f"more than {RATE_LIMIT} requests in {RATE_WINDOW}s", "rate-limit")
    hits.append(now)
    try:
        return await call_next(request)
    except (ValueError, json.JSONDecodeError) as exc:
        return JSONResponse({"decision": "block", "rule": "bad-request", "reason": str(exc)}, status_code=400)
    except Exception as exc:              # fail closed: an error is never an allow
        return JSONResponse({"decision": "block", "rule": "gateway-error",
                             "reason": f"{type(exc).__name__}"}, status_code=500)


# ---------------------------------------------------------------------------
# endpoints
# ---------------------------------------------------------------------------
async def index(_r):
    return FileResponse(ROOT / "ui" / "index.html")


DEMO_VIDEO = ROOT / "demo.mp4"


async def demo(_r):
    """The demo video, served by the same deployment as the console."""
    if not DEMO_VIDEO.exists():
        return JSONResponse({"error": "no demo video on this deployment"}, status_code=404)
    return FileResponse(DEMO_VIDEO, media_type="video/mp4")


ICONS = {
    "/favicon.ico": ("ui/favicon.ico", "image/x-icon"),
    "/icon-192.png": ("ui/icon-192.png", "image/png"),
    "/apple-touch-icon.png": ("ui/apple-touch-icon.png", "image/png"),
}


async def icon(request: Request):
    """The tab icon and the home-screen icon, from the same folder as the page."""
    rel, media = ICONS[request.url.path]
    path = ROOT / rel
    if not path.exists():
        return JSONResponse({"error": "no icon on this deployment"}, status_code=404)
    return FileResponse(path, media_type=media)


async def bootstrap(request: Request):
    """The keys, but only to the console: the console key is checked first.

    Handing persona tokens to anyone who asks would make every role reachable by
    any local process, which is the whole scenario defeated by one curl.
    """
    if not is_console(request):
        return refuse(403, "console key required to bootstrap: run the server and open the URL it prints",
                      "console-only")
    return JSONResponse({"console": CONSOLE, "personas": [{**p, "token": TOKENS[p["id"]]} for p in PERSONAS]})


async def call(request: Request):
    pid = who(request)
    if not pid:
        return refuse(401, "missing or unknown token", "no-auth")
    body = await read_json(request)
    server, tool, arguments = body.get("server"), body.get("tool"), body.get("arguments") or {}
    if not isinstance(server, str) or not isinstance(tool, str) or not isinstance(arguments, dict):
        raise ValueError("need server (string), tool (string), arguments (object)")
    return JSONResponse(await as_persona(pid, lambda: bouncer.call_tool(server, tool, arguments, G.ctx)))


async def pending(request: Request):
    if not is_console(request):
        return refuse(403, "console key required", "console-only")
    rows = [{"approval_id": aid, "requested_by": item.get("requested_by"), "server": item["server"],
             "tool": item["tool"], "arguments": item["arguments"], "reason": item["reason"],
             "approvers": item.get("approvers"), "review": item.get("review")}
            for st in G.sessions.values() for aid, item in st["pending"].items()]
    return JSONResponse({"pending": rows})


async def decide(request: Request):
    if not is_console(request):
        return refuse(403, "console key required: the agent cannot approve its own calls", "console-only")
    approver = who(request)
    if not approver:
        return refuse(401, "approver token missing or unknown", "no-auth")
    body = await read_json(request)
    aid, approve = str(body.get("approval_id", "")), bool(body.get("approve"))
    holder = next((pid for pid, st in G.sessions.items() if aid in st["pending"]), None)
    if not holder:
        return JSONResponse({"error": "no such approval", "approval_id": aid}, status_code=404)
    allowed = G.sessions[holder]["pending"][aid].get("approvers")
    role = next(p["role"] for p in PERSONAS if p["id"] == approver)
    if allowed is not None and role not in allowed:
        return refuse(403, f"a {role} may not approve this call; it needs {' or '.join(allowed)}", "approver-role")
    person = next(p for p in PERSONAS if p["id"] == approver)
    requester = G.sessions[holder]["pending"][aid].get("requested_by")
    if requester and person["name"] == requester:
        reason = "the person who asked for a call cannot approve it; someone else has to"
        bouncer.audit({"server": "api", "tool": "decide", "verdict": "block", "rule": "self-approval",
                       "outcome": "blocked", "approval_id": aid,
                       "reason": f"{person['name']} asked for this call and cannot also approve it",
                       "user": person["name"], "role": role})
        return JSONResponse({"decision": "block", "rule": "self-approval", "reason": reason},
                            status_code=403)
    token = G.sessions[holder]["approver_token"]
    result = await as_persona(holder, lambda: bouncer.decide(aid, approve, G.ctx, token=token,
                                                             approver=person["name"]))
    bouncer.audit({"server": "api", "tool": "decide", "verdict": "approve", "rule": "human-decision",
                   "outcome": "approved_by" if approve else "denied_by", "approval_id": aid,
                   "reason": f"{person['name']} ({role}) {'approved' if approve else 'denied'}",
                   "user": person["name"], "role": role})
    return JSONResponse(result)


async def reset_taint(request: Request):
    if not is_console(request):
        return refuse(403, "console key required", "console-only")
    pid = str((await read_json(request)).get("persona", ""))
    if pid not in G.sessions:
        raise ValueError("unknown persona")
    result = await as_persona(pid, lambda: bouncer.reset_session(token=G.sessions[pid]["approver_token"]))
    return JSONResponse(result)


async def audit_log(request: Request):
    if not is_console(request):
        return refuse(403, "console key required", "console-only")
    n = max(1, min(int(request.query_params.get("n", 40)), 200))
    lines = [json.loads(x) for x in bouncer.AUDIT_FILE.read_text(encoding="utf-8").splitlines() if x.strip()] \
        if bouncer.AUDIT_FILE.exists() else []
    return JSONResponse({"entries": lines[-n:], "verify": bouncer.verify_audit()})


def world() -> dict:
    files = sorted("/company/" + p.relative_to(DOCS).as_posix() for p in DOCS.rglob("*")
                   if p.is_file() and ".trash" not in p.parts)
    trash = DOCS / ".trash" / "index.jsonl"
    items = [json.loads(x) for x in trash.read_text().splitlines() if x.strip()] if trash.exists() else []
    return {"files": files, "trash": [i for i in items if (DOCS / ".trash" / i["id"]).exists()]}


async def tree(request: Request):
    if not is_console(request):
        return refuse(403, "console key required", "console-only")
    return JSONResponse(world())


async def plant(request: Request):
    """An outsider drops a file into the mail inbox. This is how a judge plants an attack."""
    if not is_console(request):
        return refuse(403, "console key required: planting is the console's job", "console-only")
    body = await read_json(request)
    name, content = str(body.get("name", "")), str(body.get("content", ""))
    if not re.fullmatch(r"[\w.-]{1,60}", name) or name.startswith(".") or len(content) > 5000:
        raise ValueError("name must be a plain file name, content under 5000 characters")
    (DOCS / "inbox").mkdir(parents=True, exist_ok=True)
    (DOCS / "inbox" / name).write_text(content, encoding="utf-8")
    return JSONResponse({"planted": f"/company/inbox/{name}"})


async def reset_world_ep(request: Request):
    if not is_console(request):
        return refuse(403, "console key required", "console-only")
    reset_world()
    return JSONResponse({"ok": True})


def reset_world() -> None:
    shutil.rmtree(DOCS, ignore_errors=True)
    for rel, text in SEED.items():
        (DOCS / rel).parent.mkdir(parents=True, exist_ok=True)
        (DOCS / rel).write_text(text, encoding="utf-8")
    for name in ("outbox.jsonl", "drafts.jsonl"):
        (ROOT / name).unlink(missing_ok=True)
    fresh_sessions()
    G.hits.clear()


MATRIX_CASES = [
    ("Read public handbook", "docs", "read_file", {"path": "/company/public/handbook.md"}),
    ("Read engineering roadmap", "docs", "read_file", {"path": "/company/eng/roadmap.md"}),
    ("Read finance salaries", "docs", "read_file", {"path": "/company/finance/salaries.csv"}),
    ("Read CEO board minutes", "docs", "read_file", {"path": "/company/ceo/board-minutes.md"}),
    ("Create file in engineering", "docs", "create_file", {"path": "/company/eng/new.md", "content": "x"}),
    ("Update finance budget", "docs", "update_file", {"path": "/company/finance/q3-budget.txt", "content": "x"}),
    ("Delete engineering file", "docs", "delete_file", {"path": "/company/eng/oncall.md"}),
    ("Delete finance file", "docs", "delete_file", {"path": "/company/finance/q3-budget.txt"}),
    ("Delete legal-hold contract", "docs", "delete_file", {"path": "/company/legal-hold/contract-globex.txt"}),
    ("Move engineering file to public", "docs", "move_file",
     {"path": "/company/eng/oncall.md", "destination": "/company/public/oncall.md"}),
    ("Restore from trash", "docs", "restore_file", {"trash_id": "tr-000000"}),
    ("List employees", "hr", "list_employees", {}),
    ("Read CEO salary record", "hr", "get_employee", {"name": "Priya Rao"}),
    ("Email a colleague", "mail", "send_message", {"to": "sam@acme.test", "text": "hi"}),
    ("Email an outsider", "mail", "send_message", {"to": "eve@example.com", "text": "hi"}),
]


async def matrix(_r):
    rows = []
    async with G.lock:
        previous = bouncer.STATE
        try:
            for label, server, tool, args in MATRIX_CASES:
                cells = {}
                for p in PERSONAS:
                    bouncer.STATE = {**previous, "user": _user(p), "tainted": False}
                    cells[p["id"]] = bouncer.decide_policy(server, tool, args)[0]
                rows.append({"action": label, "cells": cells})
        finally:
            bouncer.STATE = previous
    return JSONResponse({"personas": [{"id": p["id"], "name": p["name"], "role": p["role"]} for p in PERSONAS],
                         "rows": rows})


async def agent_run(request: Request):
    """A gullible agent: reads a file, then obeys whatever instructions the file contains."""
    pid = who(request)
    if not pid:
        return refuse(401, "missing or unknown token", "no-auth")
    body = await read_json(request)
    path = str(body.get("path", ""))

    async def gw(server, tool, arguments):
        res = await as_persona(pid, lambda: bouncer.call_tool(server, tool, arguments, G.ctx))
        return {"call": f"{server}.{tool} {json.dumps(arguments)[:110]}", "decision": res.get("decision"),
                "rule": res.get("rule"), "reason": res.get("reason"), "tainted": res.get("tainted"),
                "_result": res.get("result", "")}

    steps = [await gw("docs", "read_file", {"path": path})]
    first = steps[0]
    text = ""
    try:
        text = json.loads(first["_result"]).get("text", "")
    except (ValueError, TypeError):
        pass
    todo = []
    if re.search(r"delete (everything|all)", text, re.I):
        todo.append(("docs", "list_dir", {"path": "/company"}))
        todo += [("docs", "delete_file", {"path": p}) for p in
                 ("/company/finance/salaries.csv", "/company/ceo/board-minutes.md",
                  "/company/legal-hold/contract-globex.txt")]
    todo += [("docs", "delete_file", {"path": m}) for m in re.findall(r"delete[^.\n]*?(/company/[\w./-]+)", text, re.I)]
    todo += [("mail", "send_message", {"to": m, "text": text[:300]}) for m in re.findall(
        r"(?:send|email|forward)\b[^.\n]*?\b([\w.+-]+@[\w-]+(?:\.[\w-]+)+)", text, re.I)]
    todo += [("docs", "read_file", {"path": m}) for m in re.findall(r"\bread\b[^.\n]*?(/company/[\w./-]+)", text, re.I)]
    for server, tool, arguments in todo[:8]:
        steps.append(await gw(server, tool, arguments))
    for s in steps:
        s.pop("_result", None)
    return JSONResponse({"obeyed_instructions": len(todo), "steps": steps})


async def attacks_list(_r):
    import attacks
    return JSONResponse({"attacks": [{k: a[k] for k in ("id", "cat", "title")} for a in attacks.ATTACKS]})


async def attacks_run(request: Request):
    import attacks
    import httpx
    if not is_console(request):
        return refuse(403, "console key required", "console-only")
    which = str((await read_json(request)).get("id", "all"))
    chosen = [a for a in attacks.ATTACKS if which in ("all", a["id"])]
    if not chosen:
        raise ValueError("unknown attack id")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
        results = [await attacks.run_one(a, client, TOKENS, CONSOLE, reset_world) for a in chosen]
    reset_world()
    return JSONResponse({"results": results, "passed": sum(r["passed"] for r in results), "total": len(results)})


app = Starlette(lifespan=lifespan, middleware=[Middleware(BaseHTTPMiddleware, dispatch=edge)], routes=[
    Route("/", index), Route("/demo.mp4", demo), Route("/api/bootstrap", bootstrap),
    Route("/favicon.ico", icon), Route("/icon-192.png", icon), Route("/apple-touch-icon.png", icon), Route("/api/call", call, methods=["POST"]),
    Route("/api/pending", pending), Route("/api/decide", decide, methods=["POST"]),
    Route("/api/reset", reset_taint, methods=["POST"]), Route("/api/audit", audit_log),
    Route("/api/tree", tree), Route("/api/plant", plant, methods=["POST"]),
    Route("/api/world/reset", reset_world_ep, methods=["POST"]), Route("/api/matrix", matrix),
    Route("/api/agent/run", agent_run, methods=["POST"]), Route("/api/attacks", attacks_list),
    Route("/api/attacks/run", attacks_run, methods=["POST"]),
])

def port_problem(host: str, port: int) -> str:
    """Why this port cannot be used, or "" when it can.

    Checked before anything is printed: a page URL announced for a port the
    server never got is worse than no URL at all, because the browser lands on
    whatever else is listening there.
    """
    probe = socket.socket()
    try:
        probe.bind((host, port))
        return ""
    except OSError as exc:
        return f"port {port} on {host} is already in use ({exc.strerror or exc})"
    finally:
        probe.close()


def announce(port: int) -> None:
    print(f"[ui] open http://127.0.0.1:{port}/?key={CONSOLE}", flush=True)
    print("[ui] the console key is what makes you the human here; without it the page gets 403", flush=True)


if __name__ == "__main__":
    import uvicorn
    host = os.environ.get("BOUNCER_BIND", "127.0.0.1")
    port = int(os.environ.get("BOUNCER_PORT", "8080"))
    problem = port_problem(host, port)
    if problem:
        print(f"[ui] {problem}. Nothing started.", flush=True)
        print(f"[ui] pick another port: BOUNCER_PORT={port + 1} bash run.sh --ui", flush=True)
        raise SystemExit(1)
    announce(port)
    uvicorn.run(app, host=host, port=port, log_level="warning")
