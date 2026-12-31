# CyberRange

**VM-based Red, Blue & Purple team training and validation platform.**

A control-plane MVP implementing the [CyberRange product spec](docs/PRODUCT_SPEC_SUMMARY.md):
isolated range provisioning through a lifecycle state machine, a scenario/TTP
catalog mapped to MITRE ATT&CK, role-aware workspaces, a synchronized evidence
timeline, explainable scoring, Purple-team replay comparison, and an
append-only audit ledger.

This MVP is written against the **Python standard library only** - no pip
install, no build step. It runs anywhere Python 3.10+ is available.

```
┌──────────────┐   REST/JSON    ┌──────────────────────────────────────┐
│  Web         │ ─────────────► │  Control plane (stdlib HTTP + SQLite) │
│  dashboard   │                │  ┌────────┬──────────┬──────────────┐ │
│  (frontend/) │ ◄───────────── │  │catalog │ lifecycle│ scoring/RBAC │ │
└──────────────┘                │  └────────┴──────────┴──────────────┘ │
                                │   service ─► SQLite (ranges, events,   │
                                │              evidence, audit)          │
                                └──────────────────────────────────────┘
```

## Setup

### Prerequisites

| Need | For | Without it |
|---|---|---|
| **Python 3.10+** | everything | nothing runs |
| **Docker** (Desktop or Engine) | real container execution | modules fall back to simulation |
| Git | cloning this repo | — |

No `pip install` is required for the control plane or the tests — the core is
Python standard library only. Docker is optional but strongly recommended:
without it, red/blue exercises have little for the defender to hunt (see the
note below).

### Run it

```bash
git clone https://github.com/sundi133/cyberange.git
cd cyberange

export CR_ADMIN_PASSWORD=admin   # dev only: lets `make serve` + `make seed` agree
make serve            # terminal 1 — starts the dashboard + API on :8080
make seed             # terminal 2 — creates prof/red1/blue1 + a running exercise
```

`make serve` runs until you stop it (Ctrl-C), so `make seed` goes in a second
terminal (export the same `CR_ADMIN_PASSWORD` there). Then open
<http://127.0.0.1:8080/>. Leaving `CR_ADMIN_PASSWORD` unset is the secure
default — the server then generates a random admin password and prints it once
to its log, but `make seed` can't log in as admin without it, so set it for the
local loop.

`make seed` prints the accounts it created and which execution mode is active:

| Username | Password | Role | Lands on |
|---|---|---|---|
| `admin` | `$CR_ADMIN_PASSWORD` | admin | Catalog |
| `prof` | `profpass` | instructor | Catalog |
| `red1` | `redpass` | red | Exercise |
| `blue1` | `bluepass` | blue | Exercise |

Sign red and blue in from **two different browsers** (or one normal and one
private window) so both sides are live at once — that contrast is the point of
the exercise.

### Check the execution mode

```bash
curl -s localhost:8080/api/health | python3 -m json.tool
```

`"mode": "docker"` means attacks execute for real. `"mode": "simulated"` means
no Docker daemon was reachable — start Docker, then **restart `make serve`**
(the check runs once at boot). Every module card in the catalog is badged
**⚡ Real exec** or **◦ Simulated** so you know which you will get before
launching; Windows modules always simulate until the [VM tier](deploy/vm/PROXMOX_SETUP.md).

### First run, security

On first boot the platform seeds one admin account (`admin`). There is **no
default password**: set **`CR_ADMIN_PASSWORD` before first run** to choose one,
or leave it unset and the platform **generates a strong random password and
prints it once to the server log** — capture it then. Either way, change it
in-app from **Change password** (top bar). `CR_ADMIN_PASSWORD` applies only
against an empty database. Failed logins are rate-limited (lockout after
repeated failures). Then use the **Admin** tab, or `make seed`, to provision the
other roles. See [docs/ROLES.md](docs/ROLES.md) for what each role can do.

### Single sign-on (OIDC)

Enterprise SSO is optional and off by default. Turn it on with environment
variables — the control plane stays standard-library only (it runs the
Authorization Code flow and reads identity from the IdP's userinfo endpoint, so
no crypto dependency is added):

| Variable | Purpose |
|---|---|
| `CR_OIDC_ENABLED` | `1` to enable SSO |
| `CR_OIDC_ISSUER` | IdP issuer URL (endpoints are auto-discovered), e.g. `https://accounts.google.com` |
| `CR_OIDC_CLIENT_ID` / `CR_OIDC_CLIENT_SECRET` | the app registered at the IdP (confidential client) |
| `CR_OIDC_REDIRECT_URI` | `https://<your-host>/api/auth/oidc/callback` (register this at the IdP) |
| `CR_OIDC_DEFAULT_ROLE` | role for first-time SSO users (default `solo`) |
| `CR_OIDC_ADMIN_EMAILS` | comma-separated emails granted `admin` on first sign-in |
| `CR_OIDC_SCOPES` | defaults to `openid email profile` |

With it set, the login screen shows **Sign in with SSO**. First-time users are
JIT-provisioned (matched/created by email) with the default role; an admin can
change roles in the **Admin** tab. Explicit `CR_OIDC_AUTH_URL` /
`CR_OIDC_TOKEN_URL` / `CR_OIDC_USERINFO_URL` override discovery for IdPs without
a well-known document.

### Single sign-on (SAML 2.0)

For IdPs that speak SAML rather than OIDC (ADFS, Shibboleth, and many on-prem
Okta/Ping/Azure AD setups), the platform can act as a SAML Service Provider.
Unlike OIDC, SAML **cannot** be done with the standard library: the assertion
arrives through the browser, so the only thing that makes it trustworthy is its
XML-DSig signature, and verifying that needs asymmetric crypto the stdlib does
not have. SAML therefore uses one **optional dependency**, imported lazily so
the rest of the control plane stays standard-library only:

```
pip install python3-saml      # pulls xmlsec, lxml, isodate (all wheels)
```

A deployment that never sets `CR_SAML_ENABLED` never imports it; an air-gapped
install that wants SAML vendors those four wheels. The IdP's signature is
**always verified** — the SP refuses to run with every signature requirement
turned off.

| Variable | Purpose |
|---|---|
| `CR_SAML_ENABLED` | `1` to enable the SAML SP |
| `CR_SAML_ACS_URL` | this SP's Assertion Consumer Service, `https://<your-host>/api/auth/saml/acs` (register at the IdP) |
| `CR_SAML_IDP_ENTITY_ID` | the IdP's entityID |
| `CR_SAML_IDP_SSO_URL` | the IdP's SSO (HTTP-Redirect) endpoint |
| `CR_SAML_IDP_X509_CERT` | the IdP's signing certificate — PEM inline, or `@/path/to/cert.pem` |
| `CR_SAML_IDP_METADATA_FILE` / `CR_SAML_IDP_METADATA_URL` | alternative to the three fields above: fill them from IdP metadata |
| `CR_SAML_SP_ENTITY_ID` | SP entityID (defaults to the SP metadata URL) |
| `CR_SAML_SP_X509_CERT` / `CR_SAML_SP_PRIVATE_KEY` | optional SP keypair to sign AuthnRequests (`CR_SAML_SIGN_REQUESTS=1`) |
| `CR_SAML_EMAIL_ATTR` / `CR_SAML_NAME_ATTR` | pin which assertion attribute carries email / display name (otherwise common names and the NameID are tried) |
| `CR_SAML_DEFAULT_ROLE` | role for first-time SSO users (default `solo`) |
| `CR_SAML_ADMIN_EMAILS` | comma-separated emails granted `admin` on first sign-in |

Point your IdP at the SP metadata published at
`https://<your-host>/api/auth/saml/metadata`. First-time users are
JIT-provisioned by email exactly as with OIDC, and the same **Sign in with
SSO** button starts the flow. Signature verification, assertion conditions
(NotBefore/NotOnOrAfter, Audience, Destination) and single-use replay protection
are all enforced; see `backend/tests/test_saml.py`. If both OIDC and SAML are
configured, the login button uses OIDC.

### Where to go next

- **Run a lab end to end** — [docs/LAB_GUIDE.md](docs/LAB_GUIDE.md): red launches
  a real attack, blue hunts it in the SOC log search.
- **Demo to a customer** — [docs/CUSTOMER_DEMO.md](docs/CUSTOMER_DEMO.md):
  numbered red/blue/governance test cases with expected results and what each
  proves.
- **Test the platform** — [docs/TESTING.md](docs/TESTING.md): the automated
  suite, API checks, and the RBAC/fog-of-war battery.
- **Scale the catalog** — [docs/IMPORTING.md](docs/IMPORTING.md): import
  Atomic Red Team and CALDERA content (unsigned until reviewed and signed).
- **Author scenarios** — [docs/AUTHORING.md](docs/AUTHORING.md): compose new
  scenarios from a compact TTP config; the path from 10 scenarios to 100.
- **Real Windows / AD targets** — [deploy/vm/PROXMOX_SETUP.md](deploy/vm/PROXMOX_SETUP.md):
  the Proxmox VM tier, including a from-scratch path on Google Cloud.

### Other entrypoints

```bash
make demo             # run a full exercise lifecycle end-to-end in memory
make test             # run the test suite (149 tests, stdlib unittest)
make catalog          # print the seeded content summary
make help             # list all targets
```

## What's implemented (MVP slice of the spec)

| Spec area | Here |
|---|---|
| FR-01 Scenario catalog | `catalog.py` + `seed/` - search/filter scenarios & modules |
| FR-02 Topology templates | `seed/topologies.json` - declarative VM/network/identity templates |
| FR-03 Lifecycle | `lifecycle.py` - full state machine incl. QUARANTINED (admin-only release) |
| FR-06 TTP emulation | 29 signed S0/S1/S2 modules across Windows/Linux/Docker; **real container execution** for modules with an execution spec (see below), simulated otherwise |
| FR-07 Telemetry/timeline | `service.py` - synchronized UTC event timeline with integrity hashes |
| FR-08 Detection content | `detection.py` + `seed/detections.json` - versioned Sigma-like rules that **fire automatically** against real telemetry (MTTD, severity, evidence) |
| FR-09 Scoring | `scoring.py` - weighted, explainable, penalty- and override-aware |
| FR-10 Replay | `purple_compare` - baseline-to-replay coverage delta (not win/lose) |
| FR-11 Reporting | `build_report` - coverage, gaps, evidence, recommendations |
| FR-12 Administration | `rbac.py` + `auth.py` - role→permission model, **user provisioning + login (hashed passwords, session tokens)**, admin panel, audit ledger |
| FR-14 APIs | `server.py` - REST endpoints for lifecycle, catalog, evidence, scoring |
| §8 Safety | unsigned/prohibited modules blocked; S2 gated to instructor/admin |

Seeded content: **59 scenarios** (36 IT + a 23-drill **OT/SCADA pack**),
**313 signed behavior modules**, **123 ATT&CK techniques** across both the
Enterprise and **ATT&CK for ICS** matrices, **55 detection rules**, and
**8 topology templates** (including 6 Purdue-model OT ranges) - far exceeding
the MVP scope in the spec (§10, which called for 7 scenarios and 24 modules).
The OT/SCADA pack runs its protocol-expressible attacks as **live Modbus/TCP,
DNP3, IEC‑104, IEC‑61850 (GOOSE + MMS), S7comm, MQTT, OPC‑UA, CCSDS Space Packet
and MAVLink** (real frames against a simulated PLC/outstation/IED/broker/
spacecraft/airframe with a process model — tank overflow; a DNP3/IEC‑104/MMS
command or forged-GOOSE breaker trip → grid outage; an S7 PLC Stop → halted CPU;
an open-broker MQTT publish → IIoT pump override; a CCSDS telecommand → spacecraft
safe-mode; a MAVLink disarm-in-flight → loss of airframe — plus a Wireshark-openable
pcap; `cyberrange/otsim/`, no Docker needed). For hands-on controller realism, an
optional **virtual-PLC tier** (`CR_VPLC_ENABLED`, water/wastewater) gives each
range a **persistent** soft PLC with a **continuous physics loop**: an attacker's
Modbus write stays, the tank keeps evolving on its own, and the exercise **HMI
readout** (`GET /api/ranges/{id}/process`) shows the level, pump/valve and alarms
moving in real time — a range reset rolls it back. The pack and its phased gap
plan are in [OT_SCADA_ROADMAP.md](OT_SCADA_ROADMAP.md).

**Operational picture & SOC stack.** Every running exercise has a live **2.5D
battlefield** (`GET /api/exercises/{id}/battlefield`) — an SVG digital-twin of the
range topology laid out by Purdue zone that animates attack propagation, SOC
detections, SOAR containment and system impact in real time. A **SOC stack** panel
surfaces **SOAR** auto-response playbooks with MTTR, **NDR** flow/anomaly analysis
of the OT captures, and **IOC** hunting against the timeline. Self-contained,
benign **DFIR & malware-analysis labs** (static/dynamic malware triage, reverse
engineering, disk/memory/network/database/deepfake forensics) are browsable under
**DFIR Labs** and playable for score in the Practice Arena. See
[docs/GAP_CLOSURE_PLAN.md](docs/GAP_CLOSURE_PLAN.md).

## Roles & auth

The dashboard uses **login + session tokens** (see [docs/ROLES.md](docs/ROLES.md)),
with optional **TOTP multi-factor authentication** (RFC 6238 + one-time backup
codes, self-service from the **Security** menu) and **SAML 2.0 / OIDC SSO**.
Roles: `admin`, `instructor`, `red`, `blue`, `purple`, **`yellow`** (builders),
**`green`** (detection/automation), `solo`, `security_leader`. API calls send
`Authorization: Bearer <token>`.

A built-in **notification & communication** channel (bell in the top bar) lets
instructors broadcast announcements, alerts and scenario updates to everyone, a
role, a user or an exercise, and lets participants message the instructor team.
The attack console can launch a named **APT campaign** (e.g. APT29, Sandworm) or
a **randomized set of ATT&CK TTPs** drawn from the signed module catalog.

`X-CR-Role`/`X-CR-User` header identity is a dev/testing shortcut and is **off
by default** - start the server with `CR_DEV_AUTH=1` to enable it. Without it,
unauthenticated API calls are rejected (so a public deployment is not open).

## API tour

```bash
BASE=http://127.0.0.1:8080/api
TOKEN=$(curl -s -d '{"username":"admin","password":"admin"}' $BASE/login | jq -r .token)
H="-H Authorization:Bearer\ $TOKEN -H Content-Type:application/json"

curl $H $BASE/scenarios                                   # FR-01 catalog
RID=$(curl -s $H -d '{"scenario_id":"CR-PHISH-001"}' $BASE/ranges | jq -r .id)
for a in preflight provision seed ready; do
  curl -s $H -d "{\"action\":\"$a\"}" $BASE/ranges/$RID/actions >/dev/null
done
EX=$(curl -s $H -d "{\"range_id\":\"$RID\"}" $BASE/exercises | jq -r .id)
curl -s $H -d '{"module_id":"CR-MOD-PHISH-001"}' $BASE/exercises/$EX/modules
curl -s $H $BASE/exercises/$EX/timeline                   # FR-07 timeline
curl -s $H -d '{"raw_scores":{"detection":80}}' $BASE/exercises/$EX/score
curl -s $H $BASE/exercises/$EX/report                     # FR-11 report
```

Full endpoint list: [docs/API.md](docs/API.md).

For a single document covering the whole platform - content library, execution
model, detection, scoring, governance, deployment, and what is roadmap rather
than shipping - see [docs/CAPABILITIES.md](docs/CAPABILITIES.md). A formatted
customer-facing version is at
[sales/CyberRange_Capabilities.docx](sales/CyberRange_Capabilities.docx).

## Database - SQLite or Supabase/Postgres

Persistence has two interchangeable backends behind one interface (`db.py`):

- **SQLite** (default) - zero dependencies; great for local dev and tests.
- **PostgreSQL / Supabase** - used automatically when `DATABASE_URL` (or
  `SUPABASE_DB_URL`) is set to a `postgres://` DSN. Requires the `psycopg`
  driver (`backend/requirements.txt`; already installed in the Docker image).

```bash
# Point at your Supabase Postgres connection string (Project → Settings →
# Database → Connection string → URI). Supabase requires TLS:
export DATABASE_URL='postgresql://postgres:<pw>@db.<ref>.supabase.co:5432/postgres?sslmode=require'
cd backend && python3 -m cyberrange serve
```

The app creates its tables on boot (`CREATE TABLE IF NOT EXISTS`). A standalone
[supabase/schema.sql](supabase/schema.sql) is provided if you prefer to
provision the schema (and add RLS) ahead of time. The server connects with the
Postgres/service credentials and enforces access in the RBAC layer, so
row-level security is optional. The same code is verified against real Postgres
in CI-style tests; SQLite remains the default so nothing needs Postgres to run.

## On-prem sizing & cloud testing

To run CyberRange on-premises with **real Linux and Windows targets**:
- **[docs/ONPREM_RUNBOOK.md](docs/ONPREM_RUNBOOK.md)** — the step-by-step install
  runbook (Proxmox host, API token, Linux + Windows + DC templates, control-plane
  env, validation, day-2 ops, troubleshooting).
- **[DEPLOYMENT_SIZING.md](DEPLOYMENT_SIZING.md)** — how much hardware it takes
  (one box vs a cluster, RAM sizing), why Windows needs KVM VMs rather than
  containers, and how to **test it on a single cloud VM** (incl. the Google Cloud
  nested-virtualization requirement and rough costs).

## Deploy to Railway

The app is a single Docker service and deploys to [Railway](https://railway.app)
from the included `Dockerfile` + `railway.json`. Full steps and caveats:
[docs/DEPLOY.md](docs/DEPLOY.md). In short:

1. Push this repo to GitHub, then Railway → **New Project → Deploy from GitHub**
   (or `railway up` with the CLI). Railway builds the Dockerfile.
2. Set **`CR_ADMIN_PASSWORD`** to a strong value (the seeded admin login). Do
   **not** set `CR_DEV_AUTH`.
3. Railway injects `PORT` and gives you a public HTTPS URL. Add a Volume at
   `/app/backend/data` so the SQLite DB survives redeploys.
4. Open the URL, sign in as `admin` / your `CR_ADMIN_PASSWORD`, provision users.

Caveat: **real container execution doesn't run on Railway** (no Docker daemon
inside the app container), so modules fall back to simulation and detection uses
technique-basis rules. Log-basis detection over real container output needs a
Docker host - run locally, or a VM host in Phase 2. Everything else works.

## Running with Docker

```bash
docker compose up            # serves on http://127.0.0.1:8080
```

## Layout

```
backend/
  cyberrange/
    lifecycle.py    range lifecycle state machine (FR-03)
    rbac.py         roles & permissions (FR-12, §8)
    scoring.py      explainable weighted scoring (FR-09)
    catalog.py      content catalog + search (FR-01)
    db.py           SQLite persistence
    service.py      orchestration: ranges, exercises, evidence, audit
    server.py       stdlib HTTP router + static file serving (FR-14)
    __main__.py     CLI: serve | demo | catalog
    seed/           scenarios, modules, topologies, tactics, reference
  tests/            132 unittest tests
frontend/           single-page operator dashboard (no build step)
docs/               spec summary, API reference, capabilities document
```

## Real vs. simulated execution

Behavior modules run through an **execution adapter** (`execution.py`):

- **DockerAdapter** - when Docker is available and a module carries an
  `execution` spec, the module's benign command runs for real inside a
  throwaway, **network-isolated** container (`--network none`, constrained
  memory/cpu/pids, `--no-new-privileges`, no host mounts, `--rm`). Its actual
  stdout/stderr, exit code, and timing are captured as timeline events. Twelve
  Linux/Docker modules ship with real execution specs (recon, Linux exec,
  Linux discovery, container discovery, container runtime, and more).
- **SimulatedAdapter** - for modules without an execution spec (e.g. the
  Windows modules) or when Docker is down, the module emits the telemetry it
  *declares* it would produce. The system degrades gracefully to simulation.

Every timeline event's payload carries `real: true|false`, and the dashboard
tags each event **real** or **sim** so operators always know which is which.
This is the first cut of the spec's execution-adapter seam; the same interface
later drives agents on real VM targets (KVM/Proxmox/VMware), Phase 2.

## Live container ranges (persistent, connected targets)

By default a range is control-plane state and modules run in throwaway
containers. Set **`CR_LIVE_RANGES=1`** (with Docker available) to make a range a
**real, persistent environment**: provisioning stands up an isolated per-range
network (`--internal`, no egress) with a persistent **victim** host and a
reachable **webapp** target. TTP modules then run **inside the victim** (via
`docker exec`), so:

- a **foothold persists across steps** (files/processes written in one step are
  there in the next - a real kill chain, not atomic one-shots), and
- targets are **reachable over the range network** (e.g. `wget http://webapp`
  from the victim), so behaviors can traverse a connected target set.

Identity scenarios also stand up a **real LDAP directory** target (`dc`, seeded
with synthetic domain users) - an **AD-style identity attack surface** you can
enumerate over LDAP (`CR-MOD-AD-DISC-001` → real account discovery, T1087).

`reset` recycles the targets to a clean state (kept the range/network);
`destroy` tears down all containers + the network. Everything is labelled
`cyberrange=<range_id>`, non-privileged, and memory/pid-capped.

**Real Windows / Active Directory** endpoints (Kerberos/SMB/GPO - the Windows
attack surface) need full VMs and a hypervisor. A **Proxmox VM tier** ships
behind the same provisioner interface as the container tier: see
[deploy/vm/PROXMOX_SETUP.md](deploy/vm/PROXMOX_SETUP.md) to set it up, and run
`scripts/proxmox_conformance.py` against your host to verify it. The adapter is
unit-tested against a stubbed API but is **unverified against real hardware**
until that script passes, and Windows modules are still simulated.
The LDAP directory above is a Linux identity stand-in, not a Windows AD DC.

## Detection engine (real rules, not a manual verdict)

When a module runs, the **detection engine** (`detection.py`) evaluates
versioned, Sigma-like rules (`seed/detections.json`) against the timeline -
including the *real* container output - and records verdicts automatically:

- **`log`-basis rules** regex-match real captured log lines (high fidelity),
  e.g. a rule fires on `spawning nested shell` or `uid=0(root)` produced by an
  actual container. These are marked `real` on the timeline.
- **`technique`-basis rules** provide coverage for behaviors that are simulated
  rather than executed in a container.

Each detection records **which rule fired, the matched evidence line, severity,
and latency (MTTD)** - the time from the activity to the verdict. Detections
appear on the shared timeline and feed the report's detected-coverage and
scoring. Blue can still add a manual verdict, but the baseline is automatic.

Kernel-level syscall detection (Falco) is the Phase-2 sensor; this engine is
its portable analog over collected telemetry - the same model a SIEM uses.

### Real Wazuh SIEM (optional)

For a **real SIEM**, [deploy/wazuh](deploy/wazuh) brings up a full Wazuh stack
(manager + indexer + dashboard) in Docker next to CyberRange. With
`WAZUH_INGEST_ENABLED=1` the app streams every event as JSON to a file a Wazuh
agent tails; the manager evaluates CyberRange detection rules
([custom/local_rules.xml](deploy/wazuh/custom/local_rules.xml)) and raises real
alerts; a forwarder posts those back to the timeline as `basis=siem` detections
and they show in the Wazuh dashboard too. It needs a Docker host with ~4 GB RAM
(the OpenSearch indexer needs host sysctls Railway doesn't allow), so run the
SIEM here and keep the lightweight app on Railway. See
[deploy/wazuh/README.md](deploy/wazuh/README.md).

## Learning platform (teach & learn in-product)

CyberRange isn't just a range engine - students learn **inside** it, no external
LMS required:

- **Classes & rosters** - an instructor creates a class and bulk-enrolls students
  from CSV (`username,display name,password`); missing accounts are created as
  `solo` learners and generated passwords are returned to hand out.
- **Assignments** - assign any scenario that has a lesson to a class.
- **Guided lessons** - each lesson has a briefing, key concepts, ordered
  **hands-on steps** (each runs a real/simulated TTP module on the learner's own
  auto-provisioned range and tells them what to watch for), and a **knowledge
  check** that's auto-graded with explanations. The platform runs curated S2
  steps on the learner's behalf, so students get the full experience safely.
- **Progress & gradebook** - per-student status/score is tracked; instructors see
  a class gradebook (completion + average score) as accreditation-ready evidence.

Roles: `solo` is the **student** learner; `instructor` runs classes; both build
on the same RBAC. See [docs/ROLES.md](docs/ROLES.md).

## Safety model

This platform emulates **observable adversary behavior inside owned lab
assets**. The catalog favors atomic, deterministic simulations and benign
stand-ins over live malware. Modules are signed and carry a safety class
(S0/S1/S2); the `Prohibited` class (self-propagation, external targeting,
real credential theft, live malware) is never executable. The service layer
enforces this: unsigned modules are refused, and S2 actions require
instructor/admin approval.
