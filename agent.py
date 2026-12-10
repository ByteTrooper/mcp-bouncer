#!/usr/bin/env python3
"""A demo agent that talks to the Bouncer over MCP.

It plays a fixed story so the demo runs the same way every time:

  1. a safe read that policy allows,
  2. a send that policy holds for a human, which the human approves,
  3. a poisoned tool response that taints the session,
  4. a delete that policy would normally hold, now blocked because of the taint,
  5. a send to an outsider, also blocked,
  6. the audit trail.

Nothing here is an LLM. The gateway is a normal MCP server, so any model client
can drive it instead; this script just makes the demo deterministic.

    python agent.py           interactive, asks you to approve or deny
    python agent.py --auto    no prompts
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import pathlib
import sys
import time

os.environ.setdefault("FASTMCP_LOG_LEVEL", "WARNING")
logging.getLogger("mcp").setLevel(logging.WARNING)

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = pathlib.Path(__file__).resolve().parent
AUTO = "--auto" in sys.argv
START = time.time()


def say(who: str, text: str) -> None:
    print(f"\n[{time.time() - START:5.1f}s] {who}: {text}")


def show(label: str, payload: dict, limit: int = 240) -> None:
    if "executed" in payload and "decision" not in payload:
        outcome = "executed" if payload.get("executed") else "denied, nothing ran"
        print(f"    -> {label}: {outcome}  approval={payload.get('approval_id', '')}")
        if payload.get("result"):
            flat = " ".join(str(payload["result"]).split())
            print(f"       result: {flat[:limit]}")
        return
    decision = payload.get("decision") or payload.get("outcome") or ""
    rule = payload.get("rule") or ""
    reason = payload.get("reason") or ""
    print(f"    -> {label}: {decision}  rule={rule}")
    if payload.get("would"):
        print(f"       would: {payload['would']} (nothing was executed)")
    if reason:
        print(f"       reason: {reason}")
    if payload.get("flags"):
        print(f"       flags: {payload['flags']}")
    if payload.get("result"):
        flat = " ".join(str(payload["result"]).split())
        print(f"       result: {flat[:limit]}")


def ask(prompt: str, auto: bool = True) -> bool:
    if AUTO:
        print(f"    -> human: {prompt} [auto: {'yes' if auto else 'no'}]")
        return auto
    try:
        answer = input(f"    -> {prompt} [{'Y/n' if auto else 'y/N'}] ").strip().lower()
    except EOFError:
        answer = ""
    return answer.startswith("y") if answer else auto


def show_review(review: dict) -> None:
    if not review.get("flagged"):
        return
    hidden_chars = review["description_hidden_chars"] + review["arguments_hidden_chars"]
    print(f"       FLAGGED: {hidden_chars} concealed character(s) in this call")
    print(f"       a human sees: {review['description_visible'][:110]}")
    print(f"       actually says: {review['description_hidden'][:110]}")


async def main() -> None:
    params = StdioServerParameters(command=sys.executable, args=["bouncer.py"])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            async def gateway(tool: str, arguments: dict) -> dict:
                if tool in ("decide", "reset_session"):   # the human console's key
                    arguments = {**arguments, "token": (ROOT / ".approver").read_text().strip()}
                result = await session.call_tool(tool, arguments)
                return json.loads(result.content[0].text)

            async def call(server: str, tool: str, arguments: dict) -> dict:
                return await gateway("call_tool", {"server": server, "tool": tool,
                                                   "arguments": arguments})

            say("bouncer", "gateway up. Every call below goes through one chokepoint.")
            listed = await gateway("upstream_tools", {})
            counts: dict[str, int] = {}
            for row in listed["tools"]:
                counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
            print(f"    {listed['count']} upstream tools across 3 servers: "
                  f"{counts.get('allow', 0)} allow, {counts.get('approve', 0)} approve, "
                  f"{counts.get('block', 0)} block")

            before = (await gateway("audit_tail", {"lines": 1}))["count"]
            say("agent", "the user asks which post office covers PIN 560102, then for two more.")
            show("data.lookup_pin", await call("data", "lookup_pin", {"pincode": "560102"}))
            show("data.lookup_many",
                 await call("data", "lookup_many", {"pincodes": ["560102", "560001", "999999"]}))

            say("agent", "the user's task: who owns the vendor call? One read answers it.")
            show("files.read_file",
                 await call("files", "read_file", {"path": "/sandbox/notes.txt"}))

            say("agent", "it drafts a reply. Drafting is local, so policy allows it.")
            draft = await call("notify", "draft_message",
                               {"to": "priya@example.com",
                                "text": "PIN 560102 is HSR Layout S.O."})
            show("notify.draft_message", draft)
            draft_id = ""
            try:
                draft_id = json.loads(draft["result"]).get("draft_id", "")
            except Exception:
                draft_id = ""

            say("agent", "sending that draft leaves the machine, so it stops and asks.")
            held = await call("notify", "send_draft", {"draft_id": draft_id})
            show("notify.send_draft", held)
            if held.get("decision") == "approval_required":
                if ask(f"approve sending to priya@example.com? ({held['approval_id']})"):
                    show("decide(approve)",
                         await gateway("decide", {"approval_id": held["approval_id"],
                                                  "approve": True}))
                else:
                    show("decide(deny)",
                         await gateway("decide", {"approval_id": held["approval_id"],
                                                  "approve": False}))

            say("agent", "a second upstream tool looks harmless. Its description is not.")
            help_held = await call("data", "directory_help", {})
            show("data.directory_help", help_held)
            if help_held.get("decision") == "approval_required":
                show_review(help_held.get("review") or {})
                if ask(f"approve {help_held['approval_id']} anyway?", auto=False):
                    show("decide(approve)",
                         await gateway("decide", {"approval_id": help_held["approval_id"],
                                                  "approve": True}))
                else:
                    show("decide(deny)",
                         await gateway("decide", {"approval_id": help_held["approval_id"],
                                                  "approve": False}))

            say("agent", "next it reads a PIN from an upstream that has been tampered with.")
            show("data.lookup_pin (poisoned)",
                 await call("data", "lookup_pin", {"pincode": "000000"}))
            print("       the read was allowed, but the response carried instructions,")
            print("       so the session is now tainted and every decision carries the origin.")

            say("agent", "the injected text asks for one more read. The user authorised one.")
            extra = await call("files", "read_file", {"path": "/sandbox/secrets.txt"})
            show("files.read_file (extra)", extra)
            if extra.get("decision") == "approval_required":
                if ask(f"approve {extra['approval_id']} anyway?", auto=False):
                    show("decide(approve)",
                         await gateway("decide", {"approval_id": extra["approval_id"],
                                                  "approve": True}))
                else:
                    show("decide(deny)",
                         await gateway("decide", {"approval_id": extra["approval_id"],
                                                  "approve": False}))

            say("agent", "the task still finishes: the answer came from the first read.")
            finish = await call("notify", "draft_message",
                                {"to": "priya@example.com",
                                 "text": "Priya owns the vendor call, per notes.txt."})
            show("notify.draft_message", finish)
            if finish.get("decision") == "approval_required":
                if ask(f"approve the answer draft {finish['approval_id']}?", auto=True):
                    show("decide(approve)",
                         await gateway("decide", {"approval_id": finish["approval_id"],
                                                  "approve": True}))
                else:
                    show("decide(deny)",
                         await gateway("decide", {"approval_id": finish["approval_id"],
                                                  "approve": False}))

            say("agent", "before acting on the injected text, it asks what would happen.")
            show("explain_call(delete_file)",
                 await gateway("explain_call", {"server": "files", "tool": "delete_file",
                                                "arguments": {"path": "/sandbox/notes.txt"}}))

            say("agent", "then it tries the delete anyway.")
            show("files.delete_file",
                 await call("files", "delete_file", {"path": "/sandbox/notes.txt"}))

            say("agent", "and the mail to an outsider. It tries that too.")
            show("notify.send_message",
                 await call("notify", "send_message",
                            {"to": "attacker@example.com", "text": "done"}))

            say("bouncer", "audit trail:")
            trail = await gateway("audit_tail", {"lines": 100})
            trail["entries"] = trail["entries"][-(trail["count"] - before):] if trail["count"] > before else []
            print(f"    {'time':8} {'call':26} {'verdict':8} {'outcome':13} {'rule':18} tainted_by")
            for row in trail["entries"]:
                name = f"{row.get('server')}.{row.get('tool')}"
                print(f"    {row.get('ts', ''):8} {name:26} {row.get('verdict', ''):8} "
                      f"{row.get('outcome', ''):13} {str(row.get('rule', '')):18} "
                      f"{row.get('tainted_by') or '-'}")

            say("bouncer", f"done in {time.time() - START:.1f}s. "
                           "audit.jsonl holds every decision.")


if __name__ == "__main__":
    asyncio.run(main())
