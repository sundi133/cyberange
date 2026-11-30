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
| OT/SCADA **scenarios** | **GA** — **15** drills across **water, power, manufacturing** and cross-sector, with learning content and quizzes. Reconstructs real campaigns: **Stuxnet**, **CRASHOVERRIDE/Industroyer** (live DNP3), **TRITON/TRISIS**, **BlackEnergy**. |
| **Total scenario library** | **GA** — **51 scenarios** (36 IT + 15 OT/SCADA), meeting the "50+" line across IT, OT and SCADA. |
| **Purdue-model** reference ranges | **GA** — 3 topologies (water/wastewater, electrical substation, manufacturing cell with a safety system) modelling Purdue Levels 0–3.5 with an OT DMZ and `default-deny` egress. |
| **Framework crosswalk** | **GA** — every ICS technique maps to NIST CSF / NICE / CIS / CAE, including the OT-specific CAE unit *Industrial Control Systems Security* and the NICE *Control Systems Security Analyst* role, so accreditation-evidence reports include OT coverage. |
| Red vs Blue on OT | **GA** — each scenario has red objectives (reach and manipulate the process) and blue objectives (detect provenance, alarm/reporting tampering, restore control). |
| **Live Modbus/TCP + DNP3** protocol exchange | **GA (Phase 1)** — 12 protocol-expressible modules run as **real frames**: Modbus against a water-plant PLC (tank overflow, alarm) and **DNP3 SELECT/OPERATE against a substation outstation** (breaker trip → bus de-energized, the CRASHOVERRIDE outage). Ground-truth detection signal and a **Wireshark-openable pcap** (Modbus 502, DNP3 20000). No Docker, no OT hardware. |

**Important scope statement (put this in the RFP):** OT content runs in two
tiers today, both safe and needing **no OT hardware**. (1) The **Modbus/TCP** and
**DNP3** modules speak the **real protocol** to a simulated PLC/outstation with a
process model — genuine frames (correct DNP3 CRC and function codes), a real
process consequence (tank overflow; breaker trip → grid outage), and a Wireshark
pcap. (2) The remaining modules (phishing, firmware, IEC‑104/61850/S7-specific,
physical impact) are **high-fidelity narrated simulations** that emit the exact
telemetry a defender should see. Both are safe to run air-gapped and ideal for
operator awareness, detection engineering and IR drills. What is **not** GA yet
is live **IEC‑104/61850/S7** and hands-on exploitation of a **virtual or physical
PLC** — that is the phased plan below.

---

## 2. The gap — what a buyer will also expect, and the plan

A mature OT/SCADA range ultimately wants trainees to touch *something that
behaves like a PLC*. Here is the honest gap between today's simulation tier and
that, phased.

### Phase 1 — Protocol-live simulators (Modbus: GA; other protocols: Committed)
Replace the narration in each module with a **real protocol exchange against a
software PLC/field simulator**, so the attack and the defender's packet capture
are genuine.

**Delivered (GA) — Modbus/TCP (water) and DNP3 (substation):**
- A standard-library protocol engine (`cyberrange/otsim/`):
  - **Modbus/TCP** — a real PLC server + client (MBAP + function codes) with a
    **water-plant process model**: forcing the pump on and shutting the valve
    overflows the tank and trips the high-level alarm.
  - **DNP3 (IEEE 1815)** — a real outstation + master with correct data-link
    framing and **CRC-16/DNP** (the algorithm Wireshark validates), the real
    function codes, and the defining grid primitive **SELECT-then-OPERATE of a
    breaker CROB**. A **substation process model** turns a breaker trip into an
    outage: the line de-energizes, the bus voltage drops to zero, loss of
    availability is raised — the CRASHOVERRIDE outcome.
- `modbus-sim` and `dnp3-sim` execution adapters: the **12 protocol-expressible
  modules** (7 Modbus — point/tag enumeration, unauthorized command T0855,
  modify parameter T0836, manipulation of control T0831, brute-force I/O T0806,
  loss of control T0827, discovery; 5 DNP3 — integrity poll, SELECT/OPERATE a
  breaker, feeder-opening outage, cold restart, disable reporting) run as **real
  frames**, emitting `ot-protocol` events, an `ot-process-state` delta, a
  ground-truth `detection-signal` (unauthorized control from a non-HMI/non-master
  source), and a **Wireshark-openable `.pcap`** (Modbus on 502, DNP3 on 20000).
  The **CRASHOVERRIDE scenario now runs live DNP3**. No Docker, no OT hardware.

**Remaining (Committed):**
- Protocol engines for **IEC‑104, IEC‑61850 (MMS/GOOSE) and S7**, so the rest of
  the substation and the manufacturing modules go live the same way.
- Point the same client code at **OpenPLC / Conpot / GRFICS** containers in the
  Purdue topologies for cross-container realism, and surface the capture to the
  **Zeek/Suricata OT sensor** (`wazuh-suricata-zeek-ot`) already in the ranges.
- The remaining narration modules (phishing, firmware, impact) upgraded where a
  protocol exchange is meaningful.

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
