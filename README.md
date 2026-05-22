# Session Firewall

A monorepo prototype for governing how people, and the AI agents they
operate, interact with sensitive data. Sensors in the browser, on the
endpoint, and in front of the AI providers feed a single policy
engine; the same JSON rule blocks a pasted secret in a chat UI,
redacts a tool-call argument on its way to an LLM provider, and warns
on a typosquat `npm install`.

Personal project. Not a product. Not for sale.

---

## Why I built it

Most DLP tools focus on email and file shares. The risks that worry me
today are elsewhere: secrets typed into chat boxes, AI tool calls
that quietly do more than the user asked, package installs from the
wrong registry, SaaS sign-ins from unmanaged devices. I wanted to see
what one consistent control plane for those surfaces would look like
if you took it seriously, with real installers, real ring-based
rollout, and real audit trails, not a hand-wave.

The point was practice: Postgres-shaped schemas, MDM-shaped
installers, heuristics that an auditor can read, and a policy
language pluggable enough that I could swap the storage or the auth
or the AI provider without rewriting the rest.

I wanted to proof of concept a unified control plane for AI-assisted
development and general browsing., this prototype proves that we can 
gather identity signals from multiple sources and enforce policies 
consistently.

---

## Architecture

```
┌──────────────────────────────── Control Plane ───────────────────────────────┐
│                   Admin Console (React)     Policy Engine                    │
│                                 │                 │                          │
│                                 └────── Control-Plane API (Express + SQLite) ┤
└──────▲────────────▲────────────▲─────────────────────▲───────────────────────┘
       │            │            │                     │
 Browser Ext.  Endpoint Agent  AI Gateway          (Future) Reverse Proxy /
 (MV3)         (Node thin)    (OpenAI/Claude proxy) DNS / SSO connectors
```

### Components in this repo

| Path | Role |
|---|---|
| `packages/detectors` | Shared PII / secrets / source-code pattern library. Runs in Node **and** browser content scripts so server and client see the same verdicts. |
| `packages/policy-engine` | Stateless event → decision evaluator. Same module is used by the API, the AI gateway, and (eventually) a WASM-compiled edge build inside the extension. |
| `apps/api` | Control-plane API. Ingests events, evaluates policy, persists logs, serves the console. |
| `apps/ai-gateway` | Drop-in reverse proxy for OpenAI- and Anthropic-shaped APIs with prompt/response inspection and tool-call attribution. |
| `apps/console` | React/Tailwind admin console (dashboard, events, policy editor, fleet & ring management, intel catalog). |
| `apps/extension` | Chrome Manifest V3 extension. Intercepts prompts on major chat-based AI services (ChatGPT, Claude, Gemini, Copilot, Perplexity, and others). |
| `apps/endpoint-agent` | Thin Node agent: clipboard scanning, package-install observation, device-posture heartbeats. Optionally runs an in-process MITM proxy for managed-device deployments. |

### Data flow

```
Managed device:
  Extension ─┐
             ├─► Control-Plane API ─► Policy Engine ─► decision (block/warn/redact/allow)
  Agent ─────┤                                         │
  Gateway ───┘                                         └─► Event log (SQLite)

Unmanaged device (planned): SSO → Reverse Proxy → API → SaaS / AI
```

The interface between every plane is `event -> decision`. Adding a
new sensor (DNS resolver hook, mobile MDM, identity provider event
stream) does not touch the policy engine or the admin UI.

---

## Some choices that took thinking

**Pure-function policy engine.** The evaluator is a stateless package
with no I/O. Inputs: an event and a list of policies. Output: a
decision. That makes it trivial to unit-test, lets the AI gateway and
the browser content script run the same logic, and (planned) compiles
to WASM so the offline path enforces identically to the online one.

**Split-process installers.** The endpoint agent on Windows and macOS
runs as two pieces. A privileged background service (root or SYSTEM)
handles trust-store writes and the MITM listener. A per-user agent
handles clipboard reads, IDE config writes, and anything that needs
to know who is logged in. Trust-store writes need root, user
telemetry needs a user session, neither half can fake the other.
Both ship as proper artifacts (`.msi` with a WiX skeleton, signed and
notarized `.pkg` for macOS) so an MDM can deploy them without a hack.

**Per-machine CA, never fleet-wide.** Each install generates its own
CA on first boot, ACLs the private key to SYSTEM or root, and
reports the fingerprint back for forensic auditing. If one endpoint
is compromised the attacker gets one signing key, not the whole
fleet's. Costs the security team a tiny bit of management overhead.
Worth it.

**Detectors that compile to two runtimes.** The detector package
publishes a build usable in Node and a build usable in a Chrome MV3
content script. Same regexes, same canonical match objects. Lets the
in-page redaction overlay highlight the same spans the server stores
as the matched-data attribution.

**Tool-call attribution.** The AI gateway parses each assistant
response, pulls every structured tool call out, and labels it with
whether the user's prompt plausibly asked for it or whether the
model chose on its own. The classifier is heuristic on purpose:
every verdict is auditor-explainable. A bigger model would be more
accurate but a security analyst can't review "the model said 78%
confident". The heuristic stays even when something smarter is
layered on top.

**Safe rollout primitives.** Three features that only matter
together: draft-policy dry run against the most recent slice of real
events, device-level rings (`pilot` -> `canary` -> `broad` ->
`prod`), and a diff of subscribed catalog feeds that surfaces
newly-published indicators with a "warn first, in pilot, then
escalate" workflow. Without those, a block rule is one false
positive away from breaking the fleet.

**Supply-chain feed wiring.** The endpoint agent emits a
`cli_download` event whenever it sees an `npm install` or its
equivalent for ~13 ecosystems. The control plane subscribes to
OpenSSF and OSV malicious-package feeds plus a vulnerability feed
and treats them as queryable intel lists. Policies can match on
those lists, on edit-distance to a popular-packages list (the
typosquat case), or on the agent's own classifier output. A small
alias table reconciles OSV's ecosystem names with the agent's so the
policy author does not have to care.

**Agentic-AI observability.** Every tool call surfaced by the
gateway is its own event, joined to the originating prompt by
conversation ID. That means the existing policy language
(`event = ai_tool_call`, `action = block`) catches tool calls the
same way prompt policies catch prompts. No separate pipeline. The
admin console renders the trace as a timeline so an analyst can
answer the only question that really matters with agentic AI: did
the user tell it to do this, or did it decide on its own.

---

## Policy model

```json
{
  "id": "pol-block-secrets-ai",
  "name": "Block secrets to AI apps",
  "enabled": true,
  "priority": 10,
  "scope": { "devicePosture": "any", "rings": ["pilot"] },
  "condition": {
    "appCategory": "ai",
    "event": "prompt",
    "dataTypes": ["aws_access_key", "github_token", "openai_key"]
  },
  "action": "block",
  "message": "Secrets detected in prompt. Submission blocked."
}
```

`allow | warn | redact | block | step_up`. Highest-severity action
wins; ties broken by lowest `priority`. Same JSON drives the browser
extension, the AI gateway, and the future reverse proxy.

---

## Stack

Node.js 24 LTS, npm workspaces. `node:sqlite` (built-in) for the
control-plane store. Chrome Manifest V3 for the extension.
React 18 + Vite + Tailwind for the console. `express` for the HTTP
layer (kept boring), `node-forge` for the per-machine CA, `jose` for
OIDC and step-up verification, `adm-zip` for OSV bulk-feed parsing.

No native C or C++ addons anywhere in the tree. Every component runs
on a stock Node install without Visual Studio Build Tools, which
makes the enterprise rollout story much cheaper. No vendor SDKs in
the AI gateway either, it just speaks the OpenAI and Anthropic HTTP
shapes directly, so adding a new provider is one handler. The
extension has no bundler. Service worker plus vanilla content
scripts; smaller audit surface.

CycloneDX or SPDX SBOM via `npx @cyclonedx/cyclonedx-npm` or
`npm sbom`.

---

## What this prototype does not do yet

- Storage is a single SQLite file. Postgres swap is mechanical;
  indexes are already defined in code, just hasn't been done.
- Auth is API-key based. OIDC (Okta / Entra) is the planned
  replacement; the auth middleware is isolated to make this a
  one-file change.
- The AI gateway buffers responses before inspecting them. Streaming
  SSE inspection is a known follow-up.
- The reverse-proxy plane is sketched, not built. A future
  SSO-driven proxy would plug into the same `/v1/events` ingest,
  but the proxy itself is not in this repo.
- Dev CORS is wide open. Self-hosting beyond localhost means locking
  down origins and rotating the seeded API keys.

---

## License

Source available for review. Not licensed for production use or
redistribution. Talk to me before reusing anything.
