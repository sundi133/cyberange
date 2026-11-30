# OT / SCADA Capability — What Ships Now and the Gap Plan

This document answers the OT/SCADA line in the Cyber Range BOM
(**1.2 — "50+ prepackaged IT, OT and SCADA training scenarios with MITRE
ATT&CK mapping"**) honestly: what is in the product today, and the phased plan
to the full OT/SCADA capability a buyer expects. It is written so it can go
straight into an RFP response.

Each capability is tagged:

- **GA** — in the product today, shipped and tested.
- **Committed (Phase N)** — scoped deliverable with a defined phase, not yet GA.

---

## 1. What ships today (GA)

**An ATT&CK-for-ICS content pack** — OT/SCADA is a *separate* ATT&CK matrix
(its own 12 tactics and T0xxx techniques), and the platform now ships it as a
first-class, cohesive pack merged into the catalog:

| Item | Today |
|---|---|
| ATT&CK **for ICS** tactics | **GA** — all **12** ICS tactics (Initial Access → Impair Process Control → Impact) in the catalog, searchable and in coverage reports. |
| OT/SCADA **behaviour modules** | **GA** — **31** signed modules mapped to **real ICS technique IDs** (T0855 Unauthorized Command Message, T0836 Modify Parameter, T0821 Modify Controller Tasking, T0880 Loss of Safety, T0816 Device Restart/Shutdown, …). |
| OT/SCADA **scenarios** | **GA** — **14** drills across **water, power, manufacturing** and cross-sector, with learning content and quizzes. Reconstructs real campaigns: **Stuxnet**, **CRASHOVERRIDE/Industroyer**, **TRITON/TRISIS**, **BlackEnergy**. |
| **Total scenario library** | **GA** — **50 scenarios** (36 IT + 14 OT/SCADA), meeting the "50+" line across IT, OT and SCADA. |
| **Purdue-model** reference ranges | **GA** — 3 topologies (water/wastewater, electrical substation, manufacturing cell with a safety system) modelling Purdue Levels 0–3.5 with an OT DMZ and `default-deny` egress. |
| **Framework crosswalk** | **GA** — every ICS technique maps to NIST CSF / NICE / CIS / CAE, including the OT-specific CAE unit *Industrial Control Systems Security* and the NICE *Control Systems Security Analyst* role, so accreditation-evidence reports include OT coverage. |
| Red vs Blue on OT | **GA** — each scenario has red objectives (reach and manipulate the process) and blue objectives (detect provenance, alarm/reporting tampering, restore control). |

**Important scope statement (put this in the RFP):** today's OT modules are
**high-fidelity simulations**. Each runs in a safe container that narrates the
OT action and the exact telemetry a defender should see; it does **not** speak a
live fieldbus protocol to a real or virtual PLC. This is deliberate — it makes
the content safe to ship, run air-gapped, and use for Blue-team detection and
tabletop/process training **without any OT lab hardware**. It is the right
starting tier for operator awareness, detection engineering, and IR muscle
memory. It is **not** a hands-on-PLC emulator yet — that is the gap plan below.

---

## 2. The gap — what a buyer will also expect, and the plan

A mature OT/SCADA range ultimately wants trainees to touch *something that
behaves like a PLC*. Here is the honest gap between today's simulation tier and
that, phased.

### Phase 1 — Protocol-live simulators (Committed)
Replace the narration in each module with a **real protocol exchange against a
software PLC/field simulator**, so the attack and the defender's packet capture
are genuine:

- Software field simulators in the Purdue topologies: **OpenPLC** (Modbus/TCP,
  DNP3), **Conpot**/**GRFICS** (process + HMI), IEC-104 / IEC‑61850 simulators
  for the substation range, an S7 (Siemens) simulator for manufacturing.
- Modules issue actual `Modbus write`, `IEC‑104 control`, `S7 program` messages
  to the simulator; Blue gets **real Zeek/Suricata OT protocol logs** on the
  sensor VM already in the topology (`wazuh-suricata-zeek-ot`).
- Deliverable: the existing 31 modules upgraded from `adapter: narration` to
  `adapter: ot-sim`, no change to scenarios or scoring. Runs in containers/VMs —
  **still no physical hardware**.

### Phase 2 — Virtual PLC tier & physical-PLC bridge (Committed)
For customers who want hands-on controller realism:

- A **virtual-PLC provisioner** alongside the existing Docker/Proxmox tiers:
  per-range soft PLCs with persistent ladder/structured-text logic, an HMI VM,
  and a process-physics model (tank/level, breaker, batch) so manipulation has a
  **visible physical consequence** on the HMI.
- An optional **hardware bridge** so a customer's bench PLC (Siemens S7‑1200,
  Allen‑Bradley, Schneider) can be registered as a range target over an isolated
  OT VLAN (the Proxmox tier already does VLAN-per-range).
- Scenarios tagged `requires_ot_sim` / `requires_ot_hw` so the catalog degrades
  gracefully where the tier isn't present.

### Phase 3 — Defender tooling & OT IDS integration (Committed)
Make the Blue side as real as the Red side:

- First-class ingest from **OT-aware IDS/visibility** tools customers already
  run — **Nozomi**, **Claroty**, **Dragos**, **Microsoft Defender for IoT** —
  into the existing SIEM/telemetry pipeline, so detections are scored against
  the tool the SOC actually uses.
- Prebuilt OT detection content (asset-inventory drift, unauthorized-write,
  alarm-suppression, Purdue-boundary-crossing) mapped to the ICS techniques.

### Phase 4 — Safety, content depth & compliance (Committed)
- Expand to **50+ OT scenarios alone** (per-sector depth: oil & gas, building
  automation, rail, medical) and add an **IEC 62443 / NIST SP 800‑82** crosswalk
  beside the existing NIST CSF/NICE/CIS/CAE mapping.
- A formal **S2/S3 safety-gate review** for any module that drives real hardware
  (the signing/approval gate already exists; this extends it for OT impact).

---

## 3. How to position this in the RFP

- **Do claim today:** 50+ scenarios across IT, OT and SCADA; full ATT&CK **for
  ICS** mapping; Purdue-model ranges; OT red/blue with detection and framework
  coverage reporting; safe to run with no OT hardware.
- **Scope as Committed (phased):** live fieldbus protocol exchange, hands-on
  virtual/physical PLCs with process physics, and OT‑IDS (Nozomi/Claroty/Dragos)
  integration — Phases 1–3 above.
- **Do not claim** hands-on PLC exploitation or physical-process emulation as GA.
  It is credible and planned, not shipped.

This keeps the proposal defensible: everything tagged GA is in the repository
and tested (`backend/tests/test_ics.py`), and the phased items are scoped
engineering, not marketing.
