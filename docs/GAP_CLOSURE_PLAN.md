# Cyber Range QR — Gap-Closure Plan

**Purpose.** This document specs every requirement in the procurement QR
(*Operational Cyber Readiness Platform*) that the platform does **not** fully
meet today, with a concrete build approach, a feasibility call, and a delivery
phase. It is the engineering companion to the QR compliance matrix.

**Legend.** 🟢 shipping · 🟡 partial today · 🔴 not started · ⚙️ needs external
infrastructure (not an in-product feature).

**Design constraints that shape every approach below**
- Control plane is **Python standard library only**, SQLite by default,
  Postgres/Supabase optional. No build step; no mandatory third-party package.
- Frontend is **no-build vanilla JS** served by the stdlib HTTP server.
- Must run **air-gapped** — so nothing may depend on a CDN, a cloud API, or a
  package install at runtime. New features are written to the same bar.

---

## Phase 1 — Quick wins (in-platform, shipping this iteration)

These close named QR clauses with pure in-stack code and are usable by end
users through the dashboard immediately.

### 1.1 Multi-factor authentication — QR §14.1  🟡→🟢
**Gap.** Login is password + session token; no MFA.
**Approach.** `mfa.py`: RFC 6238 **TOTP** (HMAC-SHA1, 30 s step, 6 digits) with a
±1 step window, built on `hmac`/`hashlib`/`struct`/`base64` — all stdlib.
Per-user base32 secret stored on the `users` row; one-time **backup codes**
stored salted-hashed. A pure-stdlib **QR SVG** encoder (`qrsvg.py`, byte mode,
ECC-L, mask selection) renders the `otpauth://` enrolment URI so any
authenticator app scans it; the secret is also shown for manual entry (so
enrolment works even without the camera). Login gains an optional `mfa_code`;
when a user has MFA on, a correct password returns `mfa_required` and the second
factor is then required. Self-service enable/disable from the dashboard.
**Usability.** Account menu → *Security* → scan QR, confirm a code, save backup
codes. Done once; thereafter one extra 6-digit field at login.

### 1.2 Notification & communication system — QR §14.6, §13  🔴→🟢
**Gap.** No announcements, alerts, instructor messages, or participant comms.
**Approach.** `notifications` table + service CRUD. Four audiences — **broadcast**
(everyone), **role** (e.g. all blue), **user** (direct message), and **exercise**
(everyone in a run). Five kinds — announcement, alert, instructor-message,
event, scenario-update. Per-user read tracking. Participants can message
instructors (the "communication interface for participants"). Delivered through
a polled feed; no websockets needed (consistent with the rest of the UI).
**Usability.** A bell in the top bar with an unread badge and a dropdown feed;
instructors get a compose panel (pick audience + kind + text); exercise
announcements surface on the exercise screen.

### 1.3 Yellow & Green team roles — QR §4.2  🟡→🟢
**Gap.** Roles are red/blue/purple/solo/instructor/admin/security_leader; the QR
also names **Yellow** and **Green**.
**Approach.** Add both to the RBAC catalog with doctrine-aligned permission sets
— **Yellow = builders** (developers/sysadmins hardening the environment; build &
evidence focus) and **Green = detection/automation engineers** (bridge blue and
yellow; detection-engineering and replay focus). No schema change — roles are
strings already validated against the catalog.
**Usability.** Selectable at user creation; each gets a mission brief on the
exercise screen like the existing roles.

### 1.4 APT-profile picker + randomized TTP — QR §2.2  🟡→🟢
**Gap.** Scenarios are curated; no "pick an APT group" or "randomize TTPs" entry.
**Approach.** `apt.py`: a data set of named adversary profiles (e.g. APT28,
APT29, Lazarus, FIN7, Volt Typhoon, Sandworm) each mapped to their ATT&CK
technique IDs. At runtime each profile is resolved against the signed module
catalog to show which TTPs are *runnable now*. Two launch modes: **campaign**
(run the profile's runnable modules in ATT&CK-tactic order) and **randomized**
(pick N runnable modules, optionally scoped to a tactic). Both reuse the
existing signed-module execution path, so safety classes and signing still gate
everything.
**Usability.** Attack console gains an *APT campaign* dropdown and a *Randomize
TTP* button beside the existing technique picker.

---

## Phase 2 — Battlefield view & digital twin — QR §11  🔴→🟢 (shipped)
**Gap.** No 3D battlefield visualization, no digital-twin modelling, no
cyber-physical 3D. This is the single largest missing area.
**Shipped.** `battlefield.py` aggregates the range topology + timeline +
detections + SOAR runs + OT process snapshot into a node/link graph laid out by
Purdue (and mission) zone; `GET /api/exercises/{id}/battlefield` serves it. The
exercise screen renders a live **2.5D SVG board** (vanilla JS, no deps) that
polls every 3 s and draws attack propagation down the kill chain (animated red),
SOC detections, SOAR containment (green), and system impact (controllers going
degraded/offline) — with a per-zone layout, status-coloured nodes and a legend.
**Approach (feasible, honest about "3D").** A live **2.5D operational picture**:
an SVG/Canvas board in vanilla JS that renders the range **topology as nodes and
links** (data centre, enterprise, OT, telecom, C2 segments from the topology
template) and animates, in real time off the existing timeline + detection +
OT process-state feeds, **attack propagation** (which node a technique hit),
**defensive actions** (detections firing), and **system impact** (a node going
degraded/offline; the OT tank/breaker state from the virtual-PLC tier). This is
a genuine digital-twin *map* of the modelled estate driven by real exercise
data — not a game engine. True photoreal 3D (WebGL/Unity) is a separate,
heavier track and would be scoped as ⚙️ integration if the client requires
literal 3D rather than the operational picture.
**Why not literal 3D now.** A WebGL/Unity battlefield needs an asset pipeline
and a build step, which breaks the no-build / air-gap model. The 2.5D picture
delivers the decision-relevant content (propagation, impact, defence) with zero
new dependencies.

## Phase 3 — OT protocol breadth — QR §6.2  🟡→🟢 (shipped)
**Gap.** Live Modbus & DNP3 match the named list; OPC, MQTT, CCSDS, Space-packet,
MavLink do not (the platform also ships IEC-104/61850/S7 as bonus).
**Shipped.** Four new stdlib engines in `otsim/` (real wire frames, pcap,
detection mapping), each with an execution adapter, modules, a scenario and
tests: **MQTT 3.1.1** (`mqtt.py` — broker + client + IIoT gateway; open-broker
publish / topic hijack → pump/valve override), **OPC-UA binary** (`opcua.py` —
HEL/ACK + OpenSecureChannel + Read/Write; SecurityPolicy=None is the vuln),
**CCSDS Space Packet** (`ccsds.py` — telecommand injection on an unauthenticated
uplink → safe-mode / payload-off), **MAVLink v1** (`mavlink.py` — command
injection → disarm-in-flight = loss of airframe). 12 modules + 4 scenarios +
3 new topologies (IIoT / space / UAV).

## Phase 4 — DFIR & malware-analysis labs — QR §5  🔴→🟢 (shipped)
**Gap.** No malware sandbox; no disk/memory/network/cloud/deepfake forensics.
**Shipped.** `dfir.py` generates 16 self-contained, deterministically gradeable
labs that fold into the standing Practice Arena competition (so scoring/progress
already work), and are browsable (flags withheld) in a new **DFIR Labs** tab via
`GET /api/dfir-labs`. Malware analysis: strings/C2 decode, SHA-256 hashing, PE
header triage, behavioural sandbox-report attribution, ROT13 & single-byte-XOR
crack-mes. Forensics: $MFT deleted-file & ADS recovery, memory injection/process
anomaly, OT-capture triage, SQLi query-log, deepfake metadata. Every artefact is
synthetic and benign; nothing executes.
**Approach.** Gradeable, self-contained lab tracks (reusing the labs/competition
engine so progress and scoring already work):
- **Malware analysis** — static (strings/hashes/PE-ELF header triage on benign
  synthetic samples), dynamic (behavioural report from a sandbox run of a benign
  stand-in), reverse engineering (crack-me style challenges).
- **Forensics** — disk (carve artefacts from a provided image), memory (triage a
  captured process list / injected-region indicators), network (analyse the
  pcaps the OT engines already produce), plus database and multimedia/deepfake
  triage challenges.
All artefacts are synthetic and benign; nothing executes live malware (the
platform's safety contract forbids it).

## Phase 5 — SOC-stack breadth — QR §2.3  🟡→🟢 (shipped)
**Gap.** SIEM ships (Wazuh); SOAR, NDR, dedicated IOC-DB/MISP, EDR/XDR labelling
are partial.
**Shipped.** **SOAR** (`soar.py`) = a playbook engine that auto-fires response
actions (isolate host / restore setpoint / block IOC / notify) off detection
events and ground-truth detection-signals, dedups per trigger, and scores **MTTR**
(latency + orchestration). **NDR** (`ndr.py`) = a Zeek/Suricata-style analyzer
that builds flows / captures / anomalies from the OT pcaps the engines produce.
**IOC-DB** (`ioc.py`) = a first-class indicator store (seeded + user-added,
`soar:respond` gated) that the IOC-hunt and detections read from. Wired into
`run_detections` and surfaced live in the exercise **SOC stack** panel plus
`/api/.../soar`, `/ndr`, `/ioc-hunt`, `/api/iocs`.

---

## Needs external infrastructure — not in-product features (⚙️)
These are deployment/architecture items the platform integrates with; they are
delivered by sizing and the provisioner tier, not by application code, and
should be scoped in the BoM, not promised as software features.

| QR | Item | How it's delivered |
|----|------|--------------------|
| §1.3, §12.3 | WAF, Load Balancer, VPN | Appliance/reverse-proxy tier in front of the control plane (e.g. nginx/HAProxy + ModSecurity + WireGuard/OpenVPN), specified in the deployment architecture. |
| §1.4, §12.1 | Dynamic scaling, **1000 concurrent VMs** | Hypervisor/orchestration tier (Proxmox/KVM pools, already a defined provisioner seam) plus horizontal control-plane nodes behind the load balancer. Sizing is in `DEPLOYMENT_SIZING.md`. |
| §14.3 | Web VM console, SSH/RDP, downloadable VPN config | Guacamole-style console gateway on the VM tier. |
| §16 | SLA, onsite engineers, quarterly updates | Contractual / vendor-operated. |
| §17 | Vendor eligibility, Make-in-India / indigenous | Bidder qualification, not a platform feature. |

---

## Delivery order & status

| Phase | Scope | QR clauses | Status |
|-------|-------|-----------|--------|
| **1** | MFA, notifications, Yellow/Green, APT picker | §14.1, §14.6/§13, §4.2, §2.2 | ✅ Shipped |
| **2** | Battlefield / digital-twin 2.5D picture | §11 | ✅ Shipped |
| **3** | OT protocols (MQTT, OPC-UA, CCSDS, MavLink) | §6.2 | ✅ Shipped |
| **4** | DFIR & malware labs | §5 | ✅ Shipped |
| **5** | SOAR / NDR / IOC-DB | §2.3 | ✅ Shipped |
| ⚙️ | WAF/LB/VPN, autoscale, VM console | §1.3/1.4/12/14.3 | Deployment architecture |

Everything in Phases 1–5 holds to the stdlib / no-build / air-gap bar, so each
lands as an adapter or module behind an interface that already exists — not a
re-architecture.
