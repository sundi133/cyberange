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
| OT/SCADA **scenarios** | **GA** — **19** drills across **water, power, manufacturing** and cross-sector, with learning content and quizzes. Reconstructs real campaigns: **Stuxnet** (live S7), **CRASHOVERRIDE/Industroyer** (live DNP3 + IEC‑104 + IEC‑61850 GOOSE & MMS), **TRITON/TRISIS**, **BlackEnergy**. |
| **Total scenario library** | **GA** — **55 scenarios** (36 IT + 19 OT/SCADA), meeting the "50+" line across IT, OT and SCADA. |
| **Purdue-model** reference ranges | **GA** — 3 topologies (water/wastewater, electrical substation, manufacturing cell with a safety system) modelling Purdue Levels 0–3.5 with an OT DMZ and `default-deny` egress. |
| **Framework crosswalk** | **GA** — every ICS technique maps to NIST CSF / NICE / CIS / CAE, including the OT-specific CAE unit *Industrial Control Systems Security* and the NICE *Control Systems Security Analyst* role, so accreditation-evidence reports include OT coverage. |
| Red vs Blue on OT | **GA** — each scenario has red objectives (reach and manipulate the process) and blue objectives (detect provenance, alarm/reporting tampering, restore control). |
| **Live Modbus + DNP3 + IEC‑104 + IEC‑61850 (GOOSE & MMS) + S7comm** protocol exchange | **GA (Phase 1)** — 24 protocol-expressible modules run as **real frames**: Modbus against a water-plant PLC (tank overflow, alarm); **DNP3 SELECT/OPERATE**, **IEC‑104 C_DC**, **GOOSE spoofing** and **MMS Write-to-Oper** against a substation (breaker trip → bus de-energized, the CRASHOVERRIDE outage); and **S7 Write Var / PLC Stop** against a Siemens PLC (forced outputs / halted CPU — the Stuxnet target). Ground-truth detection signal and a **Wireshark-openable pcap** (Modbus 502, DNP3 20000, IEC‑104 2404, GOOSE 0x88B8, MMS + S7 102). No Docker, no OT hardware. |

**Important scope statement (put this in the RFP):** OT content runs in two
tiers today, both safe and needing **no OT hardware**. (1) The **Modbus/TCP**,
**DNP3**, **IEC 60870-5-104**, **IEC 61850 (GOOSE and MMS)** and **S7comm**
modules speak the **real protocol** to a simulated PLC/outstation/IED with a
process model — genuine frames (correct DNP3 CRC, IEC‑104 APCI framing, real
GOOSE frames, real MMS/S7 over TPKT/COTP, real function codes/ASDUs), a real
process consequence (tank overflow; breaker trip → grid outage; a halted Siemens
CPU), and a Wireshark pcap. (2) The remaining modules (phishing, firmware,
physical impact) are **high-fidelity narrated simulations** that emit the exact
telemetry a defender should see. Both are safe to run air-gapped and ideal for
operator awareness, detection engineering and IR drills. **Every protocol-
expressible OT technique in the pack now runs as a real protocol exchange.** What
is **not** GA yet is hands-on exploitation of a **virtual or physical PLC** with
persistent logic — that is Phase 2 below.

---

## 2. The gap — what a buyer will also expect, and the plan

A mature OT/SCADA range ultimately wants trainees to touch *something that
behaves like a PLC*. Here is the honest gap between today's simulation tier and
that, phased.

### Phase 1 — Protocol-live simulators (Modbus + DNP3 + IEC‑104 + IEC‑61850 GOOSE & MMS + S7: all GA)
Replace the narration in each module with a **real protocol exchange against a
software PLC/field simulator**, so the attack and the defender's packet capture
are genuine.

**Delivered (GA) — Modbus/TCP (water); DNP3, IEC‑104, IEC‑61850 GOOSE & MMS (substation); S7comm (manufacturing):**
- A standard-library protocol engine (`cyberrange/otsim/`):
  - **Modbus/TCP** — a real PLC server + client (MBAP + function codes) with a
    **water-plant process model**: forcing the pump on and shutting the valve
    overflows the tank and trips the high-level alarm.
  - **DNP3 (IEEE 1815)** — a real outstation + master with correct data-link
    framing and **CRC-16/DNP** (the algorithm Wireshark validates), the real
    function codes, and the defining grid primitive **SELECT-then-OPERATE of a
    breaker CROB**.
  - **IEC 60870-5-104** — a real controlled + controlling station with correct
    **APCI framing** (I/S/U formats, sequence numbers, the STARTDT handshake)
    and real **ASDUs** (C_IC interrogation, C_DC/C_SC breaker commands).
  - **IEC 61850 GOOSE** — real GOOSE frames (EtherType 0x88B8, BER-encoded
    goosePdu) with a publisher/subscriber and a protection IED, and the signature
    **GOOSE-spoofing** attack: a forged frame with a manipulated (higher) state
    number (stNum) is accepted over the legitimate publisher and trips the
    breaker. DNP3, IEC‑104 and IEC‑61850 are all protocols Industroyer spoke.
  - **IEC 61850 MMS (ISO 9506)** — a real controlled + controlling station over
    **TPKT/COTP (port 102)** with real MMS service PDUs (initiate, getNameList,
    Read, Write) and the control primitive **a Write to a breaker's `Oper`
    attribute** (direct-operate). The client/server companion to GOOSE, and the
    protocol Industroyer used to command breakers.
  - **S7comm (Siemens)** — a real S7 PLC + engineering station over **TPKT/COTP
    (port 102)**: Setup Communication, **Read Var** / **Write Var** with real
    **S7ANY** addressing, and **PLC Stop**. The protocol Stuxnet targeted, for the
    manufacturing sector; a Write Var forces a PLC output, a PLC Stop halts the
    CPU (loss of availability).
  - DNP3, IEC‑104, GOOSE and MMS all drive a **substation process model** (a
    breaker command/trip de-energizes the line — the CRASHOVERRIDE outcome), and
    S7 drives a **manufacturing-cell model** (forced outputs / a halted CPU).
- `modbus-sim`, `dnp3-sim`, `iec104-sim`, `goose-sim`, `mms-sim` and `s7-sim`
  execution adapters: the **24 protocol-expressible modules** (7 Modbus, 5 DNP3,
  3 IEC‑104, 3 GOOSE, 3 MMS, 3 S7) run as **real frames**, emitting `ot-protocol`
  events, an `ot-process-state` delta, a ground-truth `detection-signal`
  (unauthorized control / GOOSE spoofing from an unexpected source), and a
  **Wireshark-openable `.pcap`** (Modbus 502, DNP3 20000, IEC‑104 2404, GOOSE
  0x88B8, MMS + S7 102). The **CRASHOVERRIDE scenario runs live DNP3**, with
  dedicated live DNP3, IEC‑104, GOOSE, MMS and S7 drills. No Docker, no OT
  hardware. (The MMS transport and service PDUs are faithful; its OSI
  session/presentation/ACSE association is minimal — full interop with arbitrary
  IED stacks is a later hardening item.)

**Remaining (Committed):**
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
