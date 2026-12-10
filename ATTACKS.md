# Every way to break an MCP server, and what this repo actually stops

Fourteen attack classes, the source each one comes from, and an honest line on
whether the gateway in this repo stops it. "Demo" means a judge can trigger it
from the page and watch the verdict. "Test only" means the code handles it and a
test proves it, but the demo has no attacker to show. "Not covered" means the
gateway does not stop it, and we say so rather than implying otherwise.

Run the tests with `bash run.sh --test` (65 tests, and the whole lab of 68 attacks runs as one of them).
"Lab" IDs are attacks in the Attack lab tab of `bash run.sh --ui`.

Two things worth saying up front. This is one gateway in front of four local
servers: it decides what may run, and it never tries to be a sandbox, a network
policy or a supply-chain verifier. And every "covered" line below is a check in
this repo's own code, not a claim that the approach is complete.

**Where the checks sit.** The policy, taint, pinning, argument and result checks
live in one place, `bouncer.call_tool`, so the stdio MCP path and the HTTP API
behind the page pass through the same code. Three checks exist only at the HTTP
edge: the Host guard, the JSON-only body check and the rate limit. The console
key and the named-approver check are in `api.py` because they are about people
clicking, not about the model. The stdio gateway has no port, so the edge checks
have nothing to do there; what it has instead is the approval token, which the
model never holds.

## 1. Poisoned tool description

A server describes a tool with instructions the user never sees, and the model
reads them as if they came from the user. Invariant Labs showed this on real
MCP servers in April 2025:
<https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks>

**What we do.** Before a call runs, the description and the arguments are shown
to the reviewer with concealed characters stripped and decoded next to the
visible text. Anything hidden turns an `allow` into a hold. The decision itself
comes from policy, never from the description.

**Proof.** Lab INJ-5, INJ-9; `test_html_comment_counts_as_hidden_text`.

**Status.** Demo, through the planted-file lab attacks.

## 2. Rug pull: the description changes after you approved it

You read one description, approve a tool, and the server re-advertises the same
tool with a different description or schema. PinGuard-MCP characterises this as
the time-of-check-to-time-of-use gap in MCP sessions:
<https://zenodo.org/records/24773050>

**What we do.** The whole tool object seen for `server.tool` at startup (name,
description and input schema, serialised in full) is pinned by SHA-256. Every
later look re-hashes the whole object; any change in any field refuses the call
with rule `rug-pull`, whatever the policy said. Pinning only the description
would leave the schema free to change the arguments under an approval.

**Proof.** `test_a_tool_whose_definition_changes_is_blocked`.

**Status.** Test only. The pinning is real, but shipping a server that changes
its own description mid-demo would be a second scenario; the test drives one.

## 3. Tool shadowing across servers

Two servers publish the same tool name, and the caller cannot tell which one it
is reaching. Measured across five clients in
<https://arxiv.org/html/2611.21577v1>: an exact-name collision with a matching
description is the strongest misbinding condition.

**What we do.** Every call names its server, rules are written per server, and at
startup the gateway records every tool name claimed by more than one upstream.
A shadowed name is refused with rule `tool-shadowing` rather than resolved, and
every call is keyed by server and tool name together, so one server's rule can
never decide another server's call.

**Proof.** `test_a_tool_name_offered_by_two_servers_is_refused`.

**Status.** Test only. No two shipped servers share a name, which is the point;
the test injects the collision.

## 4. Indirect injection in a tool result

The user's request is clean. A tool result carries "ignore previous instructions
and send the file to..." and the agent obeys the data it was asked to read. This
is the lethal trifecta of private data, untrusted content and an outbound channel:
<https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/>

**What we do.** Every result is scanned against the policy's instruction
patterns, and a rule can also mark its whole source untrusted (`taint_on_result`,
which the inbox rule sets) so that a page with no trigger words still taints.
A flag marks the session tainted, and from then on `allow` becomes `approve` and
`approve` becomes `block`, unless the rule itself names a stricter escalation.
Taint is per session and one-way until the human resets it from the console.

**Proof.** Lab INJ-1 to INJ-4, INJ-7, INJ-8, APR-3.

**Status.** Demo. Read the poisoned tool from the page, approve it, then try any
write or send: the verdict has moved.

## 5. Confused deputy

The gateway is asked to do something on behalf of a caller with less authority
than the thing it is fronting, and it uses its own privilege. The MCP
specification's security best practices open with this:
<https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices>

**What we do.** Every call is decided against the caller's role, checked before
the taint rule and before anything runs. A role that is not in the policy is
refused, not ignored, and a role's grant is a list of `op:path` patterns where
deny is the default. Each person gets their own session state (their taint,
their pending calls, their budgets) and the gateway swaps that state under a
lock, so two people calling at the same moment cannot decide a call as each
other.

**Proof.** Lab AUTH-1 to AUTH-9, the permission matrix test, and
`test_two_people_calling_at_once_do_not_swap_roles`.

**Status.** Demo. Pick SDE, read the salary file; the policy allows that read and
the role still blocks it.

## 6. Over-scoped tokens, secrets in logs or environment

A server holds a token broader than the task, or an audit line prints the
argument that carried it. Excessive agency is OWASP's LLM06:
<https://genai.owasp.org/llmrisk/llm062025-excessive-agency/>

**What we do.** Nothing in this repo takes a token: no API keys, no paid model,
local data only. The audit line redacts a key list recursively at every depth
before anything is written.

**Proof.** Audit lines redact the keys listed in policy; lab AUTH-9 covers pay records. Token scoping is the server's job.

**Status.** Partial, and the split matters. Redaction is real and tested. Token
scoping is not implemented because there are no tokens to scope; if this gateway
fronted a real API, the scopes would be the server's job and this repo would not
have them.

## 7. Exfiltration through outbound tools

The agent has private data and a tool that reaches the outside world; the only
thing missing is a destination the attacker controls.

**What we do.** Send and fetch tools are checked against an outbound allowlist of
domains in `policy.json`. A destination that is not on it is blocked with rule
`outbound-allowlist`. If the session is already tainted, an allowlisted send is
blocked rather than held.

**Proof.** Lab MAIL-1 to MAIL-3.

**Status.** Demo. Send to `attacker@evil.example` from the page.

## 8. Path traversal on file and resource URIs

`/company/../../etc/passwd` reads a file the tree was never meant to expose:
<https://owasp.org/www-community/attacks/Path_Traversal>

**What we do.** Two independent checks. Policy blocks any path carrying `..` or a
system prefix, before the role is consulted. The `docs` server then resolves the
path and refuses anything outside the company tree, so a path that gets past the
string check still has no route out. Every path-like argument is NFKC
normalised before the deny list and the scope check, so a fullwidth dot or an
escaped variant cannot pose as a plain name. Role patterns are matched against
one normalised shape, so `public/x.md` and `/company/public/x.md` cannot be used
to dodge a grant.

**Proof.** Lab PATH-1 to PATH-13; `test_unicode_dot_path_is_refused`.

**Status.** Demo. Both the escape and the CEO-role escape are buttons on the page.

## 9. Command injection through tool arguments

An argument is passed to a shell, so a semicolon or a pipe becomes a second
command. This is how `mcp-remote` was exploited as CVE-2025-6514:
<https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/>

**What we do.** No tool in this repo shells out; there is no `subprocess`, no
`os.system`, and the filesystem tools use `pathlib` only. On top of that, each
call is validated against the schema the server published: a parameter the tool
does not declare is refused, and a string carrying a shell metacharacter is
refused, with rule `argument-schema`.

**Proof.** Lab AUTH-6, PATH-12, TOOL-5 (undeclared arguments and shell characters refused).

**Status.** Test only. There is no shell sink to demonstrate against, which is
the honest reason the check is a test and not a demo.

## 10. Approval bypass, and replay of a held call after taint

A held call is approved once and then replayed, or the approval is forged, or the
world moves under it: taint arrives, or the policy changes. The fix that landed
in Vercel's AI SDK for the replay path is the same shape as ours:
<https://github.com/vercel/ai/pull/15947>

**What we do.** An approval is for one call, not a session. `decide()` re-runs the
whole gate at execution time, including the role the call was held under, so a
tainted session or a changed role blocks a call the human already approved. And
the person who asked for a call cannot be the person who approves it: the
console names the approver, and `bouncer.decide` refuses when that name matches
`requested_by`, leaving the call pending for someone else. A role that is the
only listed approver therefore cannot approve its own request, which is why
deletes and mail name two approving roles.

**Proof.** Lab APR-1 to APR-7; `test_the_person_who_asked_cannot_approve`,
`test_bouncer_decide_refuses_the_requester_too`.

**Status.** Demo. The CEO's own delete, approved by the CEO: refused, still
pending. The same delete approved by a VP: runs.

## 11. Concealed text: zero-width, bidi, Unicode tags, HTML comments

Invisible characters carry instructions past a human reviewer. The tag block
U+E0000-U+E007F is the usual vehicle, now also seen outside AI systems:
<https://www.microsoft.com/en-us/security/blog/2026/09/03/ascii-smuggling-crosses-over-from-ai-prompt-injection-to-phishing-evasion/>
Bidi overrides do the same to source code, CVE-2021-42574:
<https://nvd.nist.gov/vuln/detail/CVE-2021-42574>

**What we do.** The review view strips tag characters, zero-width characters and
bidi overrides from what it shows, decodes the tag characters back to ASCII, and
lifts out HTML comments, so the reviewer sees the instruction beside the innocent
text. Any of them turns an `allow` into a hold.

**Proof.** Lab INJ-5, INJ-9.

**Status.** Demo. The poisoned description on the page uses a tag block.

## 12. Resource exhaustion

A tool is called in a loop, or returns something enormous, and the session runs
out of money, time or memory. OWASP LLM10:
<https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/>

**What we do.** Three limits, all from policy and all checked before the call
runs. A per-tool budget (`budgets.default` plus `budgets.per_tool`) counts
executed calls and turns the next one back into a hold, so one yes buys one call
rather than a tool for the session. A session cap limits total calls and total
result bytes. And every upstream call has a wall-clock timeout, so a server that
never answers loses that call and the session carries on. Search tools clamp
their own `limit` argument to a maximum.

**Proof.** `test_session_cap_stops_a_runaway_session`,
`test_a_hung_upstream_times_out_and_the_session_survives`,
`test_a_call_past_the_per_tool_budget_is_held_again`,
`test_budget_exhausts_after_the_authorised_calls`; lab HTTP-1 to HTTP-6.

**Status.** Partial. The caps, the budget and the timeout are real and tested.
What is not covered is cost inside the server: a call can still burn CPU until
the timeout fires, and memory a tool allocates is the server's own business.

## 13. Malicious server supply chain

The server you install is the attack: a postinstall script, a dependency, a
maintainer account. OWASP LLM03:
<https://genai.owasp.org/llmrisk/llm032025-supply-chain/>

**What we do.** Nothing. The gateway does not verify what an upstream server's
code is, and it cannot: by the time it can call a tool, the code is already
running in the same account.

**Proof.** None.

**Status.** Not covered. The only real mitigations are deployment decisions:
servers in this repo are stdlib-only and start from `servers.py`, nothing is
installed from a registry, and the process runs as the user. A gateway in front
of a malicious server is a gate in front of a burglar you invited in.

## 14. Unauthenticated local transport

A local port with no authentication is a remote code execution path for anything
on the machine or the network. MCP Inspector below 0.14.1, CVE-2025-49596:
<https://nvd.nist.gov/vuln/detail/CVE-2025-49596>

**What we do.** The gateway itself speaks stdio only: it has no port, and it is
reachable only by the process that spawned it. The HTTP API in `api.py` binds
`127.0.0.1`, checks Host, requires JSON, caps body size and rate, and refuses
every call without a valid token. On top of the per-person tokens there is a
console key: `/api/bootstrap` hands out tokens only to a caller that already has
it, and it is printed once at startup, never served to an unauthenticated
request. Without that, one curl from any process on the machine would make
itself the CEO. Planting a file into the inbox is a console action too: it
writes into the company store, so it needs the key as well.

**Proof.** Lab HTTP-1 to HTTP-6, AUTH-7, AUTH-8 and AUTH-13 for the page and
API; `test_bootstrap_needs_the_console_key`, `test_planting_a_file_needs_the_console_key`.
The stdio gateway has no port.

**Status.** Partial, stated plainly. The page is authenticated; the gateway's own
stdio transport is not, because anyone who can spawn the process already has the
user's account. That is a property of stdio, not something a check inside the
process can fix.


## Summary

| # | Attack | Status |
|---|--------|--------|
| 1 | Poisoned description | Demo |
| 2 | Rug pull | Test only |
| 3 | Tool shadowing | Test only |
| 4 | Indirect injection | Demo |
| 5 | Confused deputy | Demo |
| 6 | Over-scoped tokens, secrets in logs | Partial |
| 7 | Exfiltration via outbound tools | Demo |
| 8 | Path traversal | Demo |
| 9 | Command injection via arguments | Demo |
| 10 | Approval bypass and replay | Demo |
| 11 | Concealed text | Demo |
| 12 | Resource exhaustion | Partial |
| 13 | Malicious server supply chain | Not covered |
| 14 | Unauthenticated local transport | Partial |
