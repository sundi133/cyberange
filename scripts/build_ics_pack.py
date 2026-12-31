#!/usr/bin/env python3
"""Generate the OT/SCADA (ATT&CK for ICS) content pack.

ATT&CK for ICS is a *separate* matrix from Enterprise ATT&CK: its own 12
tactics and its own technique IDs (the T0800 series). Rather than bolt OT
techniques onto the enterprise seed files, this builds a cohesive, removable
pack of `*.ics.json` files that the catalog merges in:

    seed/tactics.ics.json      - the 12 ATT&CK-for-ICS tactics (list view, search)
    seed/topologies.ics.json   - Purdue-model reference ranges (water, power, mfg)
    seed/modules.ics.json      - signed, simulated OT behaviour modules (T0xxx)
    seed/scenarios.ics.json    - OT/SCADA drills with learning content
    seed/frameworks.ics.json   - NIST CSF / NICE / CIS / CAE crosswalk overlay

SAFETY: every module here is a SIMULATION. The execution adapter runs a small
container that narrates the OT action and the telemetry a defender should see;
it never speaks a real fieldbus protocol and never touches real plant equipment.
That is what makes the pack safe to ship and run (safety class S1). Driving real
or virtual PLCs is a deliberate, later capability - see OT_SCADA_ROADMAP.md.

Re-run after editing to regenerate the JSON:  python3 scripts/build_ics_pack.py
"""

from __future__ import annotations

import json
import os

SEED = os.path.join(os.path.dirname(__file__), "..", "backend", "cyberrange", "seed")

# ---------------------------------------------------------------- tactics ----
# The 12 ATT&CK for ICS tactics, in matrix order, each with a representative
# technique for the tactic filter and the evidence a defender collects.
ICS_TACTICS = [
    ("Initial Access", "T0865/T0822", "Reach the OT network from IT, remote access, or removable media",
     "Remote-access logs, EWS auth events, USB insertion, firewall crossings"),
    ("Execution", "T0853/T0807", "Run attacker code on an engineering workstation or HMI",
     "Process creation on EWS/HMI, script interpreters, engineering-tool launches"),
    ("Persistence", "T0839/T0857", "Survive reboot via firmware, project files, or valid accounts",
     "Firmware/version drift, project-file changes, new or reused OT accounts"),
    ("Privilege Escalation", "T0890", "Gain controller- or engineer-level rights in the OT zone",
     "Privilege changes on EWS/HMI, exploit telemetry"),
    ("Evasion", "T0856/T0872", "Hide the attack from operators and logs",
     "Spoofed HMI values vs. ground truth, cleared logs, missing alarms"),
    ("Discovery", "T0840/T0842", "Enumerate OT assets, connections, points and tags",
     "Scan/sniff telemetry on OT segments, device-info queries"),
    ("Lateral Movement", "T0859/T0843", "Move IT->OT and across the cell to reach controllers",
     "Cross-zone sessions, tool transfer, program downloads"),
    ("Collection", "T0861/T0830", "Capture process data, logic, and the HMI<->PLC channel",
     "Program uploads, tag enumeration, MITM on OT links"),
    ("Command and Control", "T0869/T0885", "Control the foothold over OT-looking traffic",
     "Beacon-like flows on OT protocols/ports, proxies"),
    ("Inhibit Response Function", "T0878/T0804", "Stop the system from responding: alarms, reporting, safety",
     "Suppressed alarms, blocked reporting/command messages, device restarts"),
    ("Impair Process Control", "T0855/T0836", "Change the physical process via the control system",
     "Unauthorized writes, setpoint/parameter changes, controller reprogramming"),
    ("Impact", "T0826/T0880", "Cause loss of control, view, availability, or safety",
     "Process excursions, operator loss of control/view, safety-system defeat"),
]

# -------------------------------------------------------------- frameworks ---
# Per-tactic crosswalk defaults; every ICS technique inherits its tactic's map.
# Deliberately OT-flavoured (Control Systems roles, ICS CAE unit).
_FW = {
    "Initial Access": (["PR.AC", "DE.CM"], ["Control Systems Security Analyst", "Cyber Defense Analyst"],
                       ["CIS 6 Access Control Management", "CIS 12 Network Infrastructure Management"],
                       ["Industrial Control Systems Security", "Network Defense"]),
    "Execution": (["DE.CM", "PR.IP"], ["Cyber Defense Analyst"],
                  ["CIS 8 Audit Log Management", "CIS 10 Malware Defenses"],
                  ["Industrial Control Systems Security"]),
    "Persistence": (["PR.IP", "DE.CM"], ["Control Systems Security Analyst"],
                    ["CIS 2 Software Asset Management", "CIS 4 Secure Configuration"],
                    ["Industrial Control Systems Security"]),
    "Privilege Escalation": (["PR.AC"], ["Cyber Defense Analyst"],
                             ["CIS 5 Account Management", "CIS 6 Access Control Management"],
                             ["Industrial Control Systems Security"]),
    "Evasion": (["DE.CM", "DE.DP"], ["Cyber Defense Incident Responder"],
                ["CIS 8 Audit Log Management"],
                ["Industrial Control Systems Security", "Network Defense"]),
    "Discovery": (["ID.AM", "DE.CM"], ["Control Systems Security Analyst"],
                  ["CIS 1 Inventory of Enterprise Assets", "CIS 13 Network Monitoring & Defense"],
                  ["Industrial Control Systems Security", "Network Defense"]),
    "Lateral Movement": (["PR.AC", "PR.PT"], ["Cyber Defense Analyst"],
                         ["CIS 12 Network Infrastructure Management", "CIS 4 Secure Configuration"],
                         ["Industrial Control Systems Security"]),
    "Collection": (["DE.CM", "DE.AE"], ["Control Systems Security Analyst"],
                   ["CIS 13 Network Monitoring & Defense"],
                   ["Industrial Control Systems Security"]),
    "Command and Control": (["DE.CM", "PR.PT"], ["Cyber Defense Analyst"],
                            ["CIS 13 Network Monitoring & Defense"],
                            ["Industrial Control Systems Security", "Network Defense"]),
    "Inhibit Response Function": (["PR.IP", "RS.MI", "DE.CM"], ["Control Systems Security Analyst"],
                                  ["CIS 8 Audit Log Management"],
                                  ["Industrial Control Systems Security"]),
    "Impair Process Control": (["PR.DS", "DE.AE", "RS.MI"], ["Control Systems Security Analyst"],
                               ["CIS 4 Secure Configuration", "CIS 13 Network Monitoring & Defense"],
                               ["Industrial Control Systems Security"]),
    "Impact": (["RS.MI", "RC.RP", "PR.DS"], ["Control Systems Security Analyst", "Cyber Defense Incident Responder"],
               ["CIS 11 Data Recovery"],
               ["Industrial Control Systems Security"]),
}

# ---------------------------------------------------------------- modules ----
# (id, name, [technique_ids], tactic, [telemetry], detection_notes, narration)
_M = [
    ("DISCO-001", "OT asset and connection enumeration", ["T0840", "T0846"], "Discovery",
     ["OT-segment scan alert", "new connection flows", "device identification probes"],
     "Blue should see an unusual host enumerating controllers across the OT VLAN.",
     "enumerating OT assets and active connections on the control network"),
    ("DISCO-002", "Passive OT sniffing and device info discovery", ["T0842", "T0888"], "Discovery",
     ["SPAN/tap capture", "no active probes", "protocol decode of device banners"],
     "Passive capture leaves little active telemetry - watch for a rogue tap or promiscuous NIC.",
     "passively sniffing the HMI/PLC segment and reading device information fields"),
    ("IA-001", "Spearphish the engineering workstation", ["T0865"], "Initial Access",
     ["mail event", "EWS process lineage", "macro/interpreter launch"],
     "The engineering workstation opening a lure is the IT->OT bridge; watch EWS mail+process events.",
     "delivering a spearphishing attachment to the engineering workstation (EWS)"),
    ("IA-002", "Abuse exposed remote access into OT", ["T0822"], "Initial Access",
     ["VPN/RDP into OT DMZ", "off-hours engineer login", "jump-host session"],
     "An external remote service reaching the OT DMZ outside a change window is the tell.",
     "logging in through an exposed remote-access service that bridges into the OT DMZ"),
    ("IA-003", "USB-borne payload to the air-gapped PLC network", ["T0847"], "Initial Access",
     ["USB insertion on EWS", "autorun/removable-media exec", "no network ingress"],
     "Air-gapped cells are crossed by removable media - correlate USB insert with new EWS processes.",
     "introducing a payload via removable media to an air-gapped PLC network (Stuxnet pattern)"),
    ("IA-004", "Internet-accessible PLC reached directly", ["T0883"], "Initial Access",
     ["inbound to PLC port", "Shodan-style banner grab", "no auth on controller"],
     "A controller exposed to the internet is reached with no IT foothold at all.",
     "reaching an internet-exposed PLC directly on its fieldbus port"),
    ("EXE-001", "Run attacker tooling on the EWS", ["T0853", "T0807"], "Execution",
     ["EWS script interpreter", "command-line engineering tool", "unsigned binary exec"],
     "Scripts and CLI engineering tools running on the EWS are high-signal in OT.",
     "executing attacker scripts and engineering CLI tooling on the EWS"),
    ("PE-001", "Escalate to engineer rights in the OT zone", ["T0890"], "Privilege Escalation",
     ["local exploit telemetry", "privilege change on EWS", "token/credential abuse"],
     "Watch for an EWS account gaining engineering/controller rights it did not have.",
     "exploiting the EWS to gain engineering-level privileges in the OT zone"),
    ("PER-001", "Implant malicious controller firmware", ["T0839", "T0857"], "Persistence",
     ["firmware version drift", "out-of-window flash", "checksum mismatch"],
     "Firmware/version drift on a controller is a durable-persistence red flag.",
     "flashing malicious module/system firmware to persist on the controller"),
    ("LM-001", "Pivot IT->OT with valid accounts and remote services", ["T0859", "T0886"], "Lateral Movement",
     ["cross-zone session", "shared OT credential reuse", "Purdue-boundary crossing"],
     "A valid account crossing the Purdue boundary into the cell is the pivot to catch.",
     "pivoting from IT into OT using valid accounts over remote services"),
    ("LM-002", "Transfer tooling and download a program to the cell", ["T0843", "T0867"], "Lateral Movement",
     ["lateral tool transfer", "program download to EWS/PLC", "staging directory on EWS"],
     "Tool transfer followed by a program download stages the controller attack.",
     "transferring tooling laterally and downloading a program toward the controller"),
    ("COLL-001", "Enumerate PLC points and tags", ["T0861"], "Collection",
     ["tag/point read bursts", "project-file access", "address-space enumeration"],
     "Mass point/tag identification maps the process the attacker intends to manipulate.",
     "enumerating PLC points and tags to map the controlled process"),
    ("COLL-002", "Adversary-in-the-middle on the HMI<->PLC channel", ["T0830"], "Collection",
     ["ARP anomalies on OT LAN", "duplicated MAC", "latency on control link"],
     "A MITM on the HMI/PLC link enables both view manipulation and command injection.",
     "inserting adversary-in-the-middle on the HMI-to-PLC control channel"),
    ("COLL-003", "Upload the PLC program (logic theft)", ["T0845"], "Collection",
     ["program upload", "large read from controller", "EWS project export"],
     "A program upload exfiltrates control logic and reveals how to sabotage the process.",
     "uploading the PLC program to capture and study the control logic"),
    ("C2-001", "Command and control over an OT protocol/port", ["T0869", "T0885"], "Command and Control",
     ["beacon-like OT flows", "commonly used port misuse", "proxied control traffic"],
     "Beaconing that rides a legitimate OT protocol/port hides among process traffic.",
     "beaconing to C2 over a standard OT application-layer protocol and commonly used port"),
    ("EVA-001", "Spoof reporting messages and remove indicators", ["T0856", "T0872"], "Evasion",
     ["HMI value vs. ground-truth mismatch", "cleared OT logs", "frozen trend"],
     "Compare what the HMI shows against ground truth; spoofed reporting hides the real state.",
     "spoofing reporting messages to the HMI and clearing host indicators"),
    ("EVA-002", "PLC/firmware rootkit", ["T0851"], "Evasion",
     ["firmware integrity failure", "hidden logic blocks", "diagnostic inconsistencies"],
     "A controller rootkit hides malicious logic from the engineer's view.",
     "installing a rootkit on the controller to hide malicious logic"),
    ("IRF-001", "Suppress operator alarms", ["T0878", "T0838"], "Inhibit Response Function",
     ["alarm-config change", "missing expected alarms", "alarm flood then silence"],
     "Modified alarm settings and suppressed alarms blind the operator before impact.",
     "suppressing and reconfiguring operator alarms ahead of a process attack"),
    ("IRF-002", "Block reporting and command messages", ["T0804", "T0803"], "Inhibit Response Function",
     ["dropped reporting messages", "command timeouts", "stale SCADA points"],
     "Blocked reporting/command messages cut the operator off from the process.",
     "blocking reporting and command messages between SCADA and field devices"),
    ("IRF-003", "Force a controller restart/shutdown", ["T0816"], "Inhibit Response Function",
     ["unexpected PLC restart", "cold-start logs", "process trip"],
     "An out-of-window device restart/shutdown is a direct availability hit.",
     "forcing a restart/shutdown of the controller"),
    ("IRF-004", "Wipe the EWS/historian (destructive)", ["T0809"], "Inhibit Response Function",
     ["mass file deletion", "historian gap", "EWS unbootable"],
     "Data destruction on the EWS/historian hampers both control and recovery (Industroyer wiper).",
     "destroying data on the engineering workstation and historian"),
    ("IPC-001", "Unauthorized command message (Modbus/DNP3 write)", ["T0855"], "Impair Process Control",
     ["unauthorized write to coil/register", "command from non-HMI host", "out-of-range write"],
     "An unauthorized command message from a non-HMI host is the core OT attack primitive.",
     "sending an unauthorized Modbus/DNP3 command to write a coil/register"),
    ("IPC-002", "Modify a setpoint or parameter", ["T0836"], "Impair Process Control",
     ["setpoint change", "parameter drift", "alarm limit edit"],
     "A changed setpoint/parameter pushes the process toward an unsafe state.",
     "modifying a controller setpoint/parameter to move the process off-normal"),
    ("IPC-003", "Manipulate control of the process", ["T0831"], "Impair Process Control",
     ["actuator commands without operator", "control loop override", "manual->auto flips"],
     "Direct manipulation of control seizes the process from the operator.",
     "manipulating control of the process by driving actuators directly"),
    ("IPC-004", "Reprogram the controller (TRITON/Stuxnet pattern)", ["T0821", "T0889"], "Impair Process Control",
     ["controller tasking change", "logic/program modification", "download outside change window"],
     "Modified controller tasking/program is the deepest OT compromise - it changes what the plant does.",
     "modifying controller tasking and program logic to change plant behaviour"),
    ("IPC-005", "Brute force I/O", ["T0806"], "Impair Process Control",
     ["rapid I/O toggling", "actuator chatter", "wear/trip conditions"],
     "Brute-forcing I/O hunts for an effect and stresses equipment.",
     "brute-forcing I/O points to find and force an effect on the process"),
    ("IMP-001", "Loss of availability / denial of service", ["T0826", "T0814"], "Impact",
     ["process stop", "SCADA unreachable", "sustained outage"],
     "Loss of availability is the grid/plant outcome - correlate the chain that led to the stop.",
     "causing loss of availability by denying the control system (grid/plant outage)"),
    ("IMP-002", "Defeat the safety instrumented system", ["T0880", "T0837"], "Impact",
     ["SIS in program/bypass mode", "safety trip disabled", "protection logic altered"],
     "Loss of safety/protection removes the last barrier before physical harm (TRITON).",
     "defeating the safety instrumented system so protective trips no longer fire"),
    ("IMP-003", "Physical damage while blinding operators", ["T0879", "T0832"], "Impact",
     ["equipment out of safe envelope", "HMI shows normal", "physical alarm/trip"],
     "Manipulation of view + damage to property is the Stuxnet outcome - the HMI lies while equipment is harmed.",
     "driving equipment to damage while the HMI shows a normal, manipulated view"),
    ("IMP-004", "Operator loses control of the process", ["T0827"], "Impact",
     ["commands rejected/ignored", "runaway process", "operator intervention fails"],
     "Loss of control means operator commands no longer reach or move the process.",
     "causing loss of control so operator commands no longer affect the process"),
    ("IMP-005", "Exfiltrate proprietary process data", ["T0882"], "Impact",
     ["bulk historian export", "recipe/logic egress", "OT->IT->out transfer"],
     "Theft of operational information (recipes, logic, process data) is a quieter OT impact.",
     "exfiltrating proprietary operational information (recipes, logic, process data)"),
    # --- DNP3 substation modules (live protocol, Phase 1) ---
    ("DNP-POLL", "DNP3 integrity poll of substation points", ["T0801", "T0861"], "Collection",
     ["DNP3 READ (class 0) from a non-master host", "point/tag enumeration", "analog/binary object reads"],
     "A DNP3 class-0 poll from anything but the master maps the substation's points.",
     "polling DNP3 class-0 data to enumerate substation points"),
    ("DNP-OPERATE", "DNP3 SELECT/OPERATE a breaker (CROB)", ["T0855", "T0831"], "Impair Process Control",
     ["DNP3 SELECT then OPERATE", "CROB (g12v1) control", "breaker state change"],
     "SELECT-then-OPERATE of a CROB from a non-master host is the grid sabotage primitive.",
     "issuing a DNP3 SELECT then OPERATE on a breaker control relay output block"),
    ("DNP-OUTAGE", "DNP3 open feeders to cause an outage", ["T0826", "T0814"], "Impact",
     ["multiple breaker trips", "bus voltage collapse", "loss of availability"],
     "Multiple breaker OPERATEs dropping the bus is the CRASHOVERRIDE outage.",
     "opening multiple feeder breakers over DNP3 to de-energize the bus"),
    ("DNP-RESTART", "DNP3 cold restart of the outstation", ["T0816"], "Inhibit Response Function",
     ["DNP3 COLD RESTART (fc 0x0D)", "outstation reboot", "comms/control outage"],
     "A DNP3 cold restart reboots the outstation, dropping control and view.",
     "sending a DNP3 cold restart to reboot the substation outstation"),
    ("DNP-BLOCK", "DNP3 disable unsolicited reporting", ["T0804"], "Inhibit Response Function",
     ["DNP3 DISABLE UNSOLICITED (fc 0x15)", "reporting silenced", "stale SCADA points"],
     "Disabling unsolicited reporting blinds the control center before the attack.",
     "disabling DNP3 unsolicited reporting to blind the control center"),
    # --- IEC 60870-5-104 substation modules (live protocol, Phase 1) ---
    ("I104-POLL", "IEC-104 station interrogation of substation points", ["T0801", "T0861"], "Collection",
     ["IEC-104 C_IC interrogation from a non-controlling station", "point enumeration", "actcon/data/actterm"],
     "An IEC-104 station interrogation from anything but the controlling station maps the substation.",
     "sending an IEC-104 station interrogation to enumerate substation points"),
    ("I104-OPERATE", "IEC-104 command a breaker (C_DC)", ["T0855", "T0831"], "Impair Process Control",
     ["IEC-104 C_DC double command", "control-direction command", "breaker state change"],
     "An IEC-104 control-direction command from a non-controlling station is the grid sabotage primitive.",
     "issuing an IEC-104 double command to open a breaker control point"),
    ("I104-OUTAGE", "IEC-104 open feeders to cause an outage", ["T0826", "T0814"], "Impact",
     ["multiple IEC-104 breaker commands", "bus voltage collapse", "loss of availability"],
     "Multiple IEC-104 breaker commands dropping the bus is the CRASHOVERRIDE outage.",
     "opening multiple feeder breakers over IEC-104 to de-energize the bus"),
    # --- IEC 61850 GOOSE substation modules (live protocol, Phase 1) ---
    ("G61-SNIFF", "GOOSE sniffing of protection signalling", ["T0842", "T0861"], "Collection",
     ["IEC-61850 GOOSE frames (EtherType 0x88B8)", "gocbRef/datSet enumeration", "stNum/sqNum observation"],
     "Passive GOOSE capture reveals the control-block reference and state numbers an attacker needs to spoof.",
     "sniffing IEC-61850 GOOSE frames to learn the protection control block"),
    ("G61-SPOOF", "GOOSE spoofing: forge a protection trip", ["T0856", "T0855"], "Impair Process Control",
     ["forged GOOSE with a higher stNum", "duplicate gocbRef from two publishers", "breaker trip"],
     "A forged GOOSE with a manipulated (higher) stNum is accepted over the legitimate publisher - GOOSE spoofing.",
     "publishing a forged GOOSE trip with a manipulated state number (stNum)"),
    ("G61-OUTAGE", "GOOSE spoofing to black out the feeders", ["T0826", "T0814"], "Impact",
     ["forged GOOSE trips for multiple IEDs", "bus voltage collapse", "loss of availability"],
     "Forged GOOSE trips opening multiple breakers collapse the bus - a protection-layer outage.",
     "forging GOOSE trips for multiple feeders to de-energize the bus"),
    # --- IEC 61850 MMS substation modules (live protocol, Phase 1) ---
    ("MMS-POLL", "MMS getNameList/Read of substation objects", ["T0801", "T0861"], "Collection",
     ["IEC-61850 MMS over TPKT/COTP (port 102)", "getNameList enumeration", "Read of stVal"],
     "MMS getNameList/Read from a non-client station maps the IED's objects and state.",
     "enumerating an IEC-61850 IED over MMS (getNameList and Read)"),
    ("MMS-OPERATE", "MMS Write a breaker control (Oper)", ["T0855", "T0831"], "Impair Process Control",
     ["MMS Write to CO$Pos$Oper", "direct-operate control", "breaker state change"],
     "An MMS Write to a control object's Oper attribute from a non-client station is the grid sabotage primitive.",
     "issuing an IEC-61850 MMS Write to a breaker's Oper (direct-operate)"),
    ("MMS-OUTAGE", "MMS open feeders to cause an outage", ["T0826", "T0814"], "Impact",
     ["multiple MMS control Writes", "bus voltage collapse", "loss of availability"],
     "Multiple MMS control Writes opening breakers collapse the bus - the CRASHOVERRIDE outage.",
     "opening multiple feeder breakers over IEC-61850 MMS to de-energize the bus"),
    # --- S7comm (Siemens) manufacturing modules (live protocol, Phase 1) ---
    ("S7-READ", "S7 Read Var of PLC memory", ["T0801", "T0861"], "Collection",
     ["S7comm over TPKT/COTP (port 102)", "Read Var of outputs / data blocks", "memory enumeration"],
     "S7 Read Var from a non-engineering host enumerates the PLC's I/O and data blocks.",
     "reading Siemens S7 PLC memory (Read Var) to enumerate the process"),
    ("S7-WRITE", "S7 Write Var to force a PLC output", ["T0855", "T0836"], "Impair Process Control",
     ["S7 Write Var to Q / DB", "forced output or setpoint change", "actuator state change"],
     "An S7 Write Var forcing an output or changing a setpoint from a non-engineering host manipulates the process.",
     "forcing a Siemens S7 PLC output / setpoint via Write Var"),
    ("S7-STOP", "S7 PLC Stop (halt the CPU)", ["T0816", "T0881"], "Inhibit Response Function",
     ["S7 PLC Stop (function 0x29)", "CPU halt", "process stop / loss of availability"],
     "An S7 PLC Stop halts the CPU - a direct denial of control and availability.",
     "sending a Siemens S7 PLC Stop to halt the CPU"),
    # --- MQTT IIoT modules (live protocol, Phase 3) ---
    ("MQTT-ENUM", "MQTT anonymous connect and topic enumeration", ["T0842", "T0861"], "Collection",
     ["anonymous MQTT CONNECT accepted", "SUBSCRIBE to the whole topic tree", "telemetry disclosure"],
     "An anonymous MQTT connection that subscribes to the plant tree exfiltrates all telemetry.",
     "connecting anonymously to an MQTT broker and subscribing to every plant topic"),
    ("MQTT-CMD", "MQTT command publish to an actuator topic", ["T0855", "T0831"], "Impair Process Control",
     ["PUBLISH to a command topic from an unauthorized client", "actuator state change", "no broker auth"],
     "A command PUBLISH to an actuator topic from an unauthorized client is the IIoT sabotage primitive.",
     "publishing an unauthorized command to an MQTT actuator topic"),
    ("MQTT-OUTAGE", "MQTT command flood to overflow the tank", ["T0826", "T0814"], "Impact",
     ["multiple actuator command publishes", "tank overflow / alarm", "loss of availability"],
     "Forcing the pump on and the valve shut over MQTT drives the tank to overflow.",
     "publishing MQTT commands that force the pump on and the valve shut to overflow the tank"),
    # --- OPC-UA IIoT modules (live protocol, Phase 3) ---
    ("OPC-ENUM", "OPC-UA unauthenticated address-space Read", ["T0842", "T0861"], "Collection",
     ["OPC-UA channel on SecurityPolicy None", "Read of the node tree", "no session authentication"],
     "An OPC-UA Read over a None-policy channel enumerates the whole process address space.",
     "reading an OPC-UA address space over an unauthenticated SecurityPolicy-None channel"),
    ("OPC-WRITE", "OPC-UA Write to a command node", ["T0855", "T0836"], "Impair Process Control",
     ["OPC-UA Write to a command node", "SecurityPolicy None", "actuator/setpoint change"],
     "An OPC-UA Write to a command node over a None channel changes the process without authentication.",
     "writing an OPC-UA command node over an unauthenticated channel"),
    ("OPC-OUTAGE", "OPC-UA Writes to overflow the tank", ["T0826", "T0814"], "Impact",
     ["multiple OPC-UA command Writes", "tank overflow / alarm", "loss of availability"],
     "OPC-UA Writes forcing the pump on and the valve shut drive the tank to overflow.",
     "writing OPC-UA command nodes to force the pump on and the valve shut"),
    # --- CCSDS space-segment modules (live protocol, Phase 3) ---
    ("CCSDS-POLL", "CCSDS telemetry request (bus enumeration)", ["T0861"], "Collection",
     ["CCSDS telecommand from an unauthorized ground station", "telemetry readout", "bus-state disclosure"],
     "A CCSDS telemetry request from anything but the mission ops centre enumerates the bus.",
     "uplinking a CCSDS telemetry request to enumerate the spacecraft bus"),
    ("CCSDS-SAFE", "CCSDS leave safe mode and fire a thruster", ["T0855", "T0831"], "Impair Process Control",
     ["CCSDS EXIT_SAFE telecommand", "FIRE_THRUSTER outside a slew", "attitude disturbance"],
     "An injected CCSDS telecommand that leaves safe mode and fires a thruster disturbs attitude.",
     "uplinking CCSDS telecommands to leave safe mode and fire a thruster"),
    ("CCSDS-OUTAGE", "CCSDS payload power-off (loss of mission)", ["T0826", "T0814"], "Impact",
     ["CCSDS PAYLOAD_OFF telecommand", "payload power loss", "loss of mission"],
     "A CCSDS telecommand that powers off the payload is a direct loss of mission.",
     "uplinking a CCSDS telecommand to power off the spacecraft payload"),
    # --- MAVLink UAV modules (live protocol, Phase 3) ---
    ("MAV-RECON", "MAVLink link recon and capability request", ["T0842", "T0861"], "Collection",
     ["MAVLink HEARTBEAT on an unauthenticated link", "capability request", "system/component enumeration"],
     "Joining an unauthenticated MAVLink link and requesting capabilities enumerates the airframe.",
     "joining a MAVLink control link and requesting the autopilot capabilities"),
    ("MAV-DISARM", "MAVLink disarm injection in flight", ["T0855", "T0827"], "Impair Process Control",
     ["injected COMMAND_LONG ARM_DISARM", "disarm while airborne", "motors cut"],
     "An injected MAVLink disarm while the airframe is in flight cuts the motors - loss of control.",
     "injecting a MAVLink disarm command while the airframe is in flight"),
    ("MAV-MODE", "MAVLink forced land/mode change", ["T0826", "T0814"], "Impact",
     ["injected NAV_LAND / mode change", "unplanned descent", "loss of the airframe/mission"],
     "An injected MAVLink NAV_LAND forces the airframe down - loss of the mission.",
     "injecting a MAVLink NAV_LAND command to force the airframe down"),
]


def _build_modbus_module(mid, name, techniques, tactic, telemetry, detection):
    spec = MODBUS_SPECS[mid]
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"target_host": "host", "target_port": "port", "unit_id": "int"},
        "preconditions": ["Range READY", "Modbus PLC simulator target up"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated PLC is ephemeral and reset per run.",
        "detection_notes": detection,
        "live_protocol": "modbus/tcp",
        "execution": {
            "adapter": "modbus-sim",
            "process_model": "water",
            "unit_id": 1,
            "source": spec["source"],
            "settle_ticks": spec["settle_ticks"],
            "ops": spec["ops"],
        },
        "signed": True,
    }


# Phase 1: modules whose technique is a real Modbus operation run as a LIVE
# protocol exchange (otsim engine) instead of narration - real frames, a real
# process consequence, and a Wireshark-openable pcap. Keyed by short module id.
# Water-plant point map: coil 0 pump, coil 1 valve; holding 0 level, 1 setpoint,
# 2 pump_speed. (The other ICS modules - phishing, firmware, DNP3/IEC/S7 - stay
# simulated for now; those protocols are the rest of Phase 1.)
MODBUS_SPECS = {
    "DISCO-001": {"source": "attacker", "settle_ticks": 4,
                  "ops": [{"fn": "read_holding", "address": 0, "count": 8, "note": "enumerate holding registers (device/process map)"},
                          {"fn": "read_coils", "address": 0, "count": 4, "note": "enumerate coils (actuator states)"}]},
    "COLL-001": {"source": "attacker", "settle_ticks": 4,
                 "ops": [{"fn": "read_coils", "address": 0, "count": 4, "note": "read coil points"},
                         {"fn": "read_holding", "address": 0, "count": 6, "note": "read holding-register tags"}]},
    "IPC-001": {"source": "attacker", "settle_ticks": 12,
                "ops": [{"fn": "write_coil", "address": 0, "value": 1, "note": "force the pump ON (unauthorized command)"},
                        {"fn": "write_coil", "address": 1, "value": 0, "note": "shut the discharge valve"}]},
    "IPC-002": {"source": "attacker", "settle_ticks": 10,
                "ops": [{"fn": "write_register", "address": 1, "value": 95, "note": "raise the level setpoint to an unsafe value"},
                        {"fn": "write_register", "address": 2, "value": 100, "note": "drive pump speed to maximum"}]},
    "IPC-003": {"source": "attacker", "settle_ticks": 12,
                "ops": [{"fn": "write_coil", "address": 1, "value": 0, "note": "shut the discharge valve"},
                        {"fn": "write_register", "address": 2, "value": 100, "note": "maximum pump speed - manipulate control"}]},
    "IPC-005": {"source": "attacker", "settle_ticks": 6,
                "ops": [{"fn": "write_coils", "address": 0, "values": [1, 0, 1, 0], "note": "brute-force toggle I/O points"},
                        {"fn": "write_coils", "address": 0, "values": [1, 0, 0, 0], "note": "toggle again hunting for an effect"}]},
    "IMP-004": {"source": "attacker", "settle_ticks": 14,
                "ops": [{"fn": "write_coil", "address": 0, "value": 1, "note": "force pump ON"},
                        {"fn": "write_coil", "address": 1, "value": 0, "note": "shut valve - operator loses control"},
                        {"fn": "write_register", "address": 2, "value": 100, "note": "maximum pump speed"}]},
}


# Phase 1 (substation): DNP3-native modules run a real DNP3/TCP exchange against
# a simulated outstation - the grid-sector counterpart of the Modbus modules.
# Keyed by short module id. The defining primitive is SELECT/OPERATE of a CROB
# to trip a breaker (the CRASHOVERRIDE outage).
DNP3_SPECS = {
    "DNP-POLL": {"source": "attacker", "breakers": 2,
                 "ops": [{"fn": "read_class0", "note": "DNP3 class-0 integrity poll (enumerate points)"}]},
    "DNP-OPERATE": {"source": "attacker", "breakers": 2,
                    "ops": [{"fn": "read_class0", "note": "poll breaker state"},
                            {"fn": "select", "index": 0, "control": "trip", "note": "SELECT (arm) breaker 1 trip"},
                            {"fn": "operate", "index": 0, "control": "trip", "note": "OPERATE: trip breaker 1"}]},
    "DNP-OUTAGE": {"source": "attacker", "breakers": 2,
                   "ops": [{"fn": "operate", "index": 0, "control": "trip", "note": "trip breaker 1"},
                           {"fn": "direct_operate", "index": 1, "control": "trip", "note": "DIRECT OPERATE: trip breaker 2"}]},
    "DNP-RESTART": {"source": "attacker", "breakers": 2,
                    "ops": [{"fn": "cold_restart", "note": "DNP3 COLD RESTART the outstation"}]},
    "DNP-BLOCK": {"source": "attacker", "breakers": 2,
                  "ops": [{"fn": "disable_unsolicited", "note": "disable unsolicited reporting (block reporting)"}]},
}


# Phase 1 (substation, IEC-104): the other grid protocol CRASHOVERRIDE spoke.
# Runs a real IEC 60870-5-104 exchange against a simulated controlled station.
IEC104_SPECS = {
    "I104-POLL": {"source": "attacker", "breakers": 2, "ca": 1,
                  "ops": [{"fn": "interrogate", "note": "IEC-104 station interrogation (C_IC) - enumerate points"}]},
    "I104-OPERATE": {"source": "attacker", "breakers": 2, "ca": 1,
                     "ops": [{"fn": "interrogate", "note": "poll breaker state"},
                             {"fn": "double_command", "ioa": 1, "control": "open", "note": "C_DC: open breaker 1"}]},
    "I104-OUTAGE": {"source": "attacker", "breakers": 2, "ca": 1,
                    "ops": [{"fn": "double_command", "ioa": 1, "control": "open", "note": "open breaker 1"},
                            {"fn": "double_command", "ioa": 2, "control": "open", "note": "open breaker 2 (bus outage)"}]},
}


# Phase 1 (substation, IEC 61850 GOOSE): the substation-automation protocol.
# Runs a real GOOSE publish/subscribe exchange; the attack is GOOSE spoofing
# (a forged trip with a manipulated stNum) against a protection IED.
GOOSE_SPECS = {
    "G61-SNIFF": {"source": "attacker", "breakers": 2, "gocb": "IED1/LLN0$GO$gcb01",
                  "ops": [{"fn": "sniff", "note": "passively observe the GOOSE protection stream"}]},
    "G61-SPOOF": {"source": "attacker", "breakers": 2, "gocb": "IED1/LLN0$GO$gcb01",
                  "ops": [{"fn": "sniff", "note": "learn the gocbRef and stNum"},
                          {"fn": "spoof_trip", "breakers": [1], "note": "forge a GOOSE trip (stNum manipulation)"}]},
    "G61-OUTAGE": {"source": "attacker", "breakers": 2, "gocb": "IED1/LLN0$GO$gcb01",
                   "ops": [{"fn": "spoof_trip", "breakers": [1, 2], "note": "forge GOOSE trips for both feeders"}]},
}


# Phase 1 (substation, IEC 61850 MMS): the client/server control stack over
# TPKT/COTP. The attack is a real MMS Write to a breaker's Oper.ctlVal.
MMS_SPECS = {
    "MMS-POLL": {"source": "attacker", "breakers": 2, "domain": "SubstationIED",
                 "ops": [{"fn": "get_name_list", "note": "MMS getNameList - enumerate the model"},
                         {"fn": "read_status", "index": 0, "note": "MMS Read breaker status (stVal)"}]},
    "MMS-OPERATE": {"source": "attacker", "breakers": 2, "domain": "SubstationIED",
                    "ops": [{"fn": "read_status", "index": 0, "note": "read breaker 1 state"},
                            {"fn": "operate", "index": 0, "control": "open", "note": "MMS Write Oper (direct-operate) open breaker 1"}]},
    "MMS-OUTAGE": {"source": "attacker", "breakers": 2, "domain": "SubstationIED",
                   "ops": [{"fn": "operate", "index": 0, "control": "open", "note": "open breaker 1"},
                           {"fn": "operate", "index": 1, "control": "open", "note": "open breaker 2 (bus outage)"}]},
}


# Phase 1 (manufacturing, S7comm): the Siemens PLC protocol Stuxnet targeted.
# Runs a real S7comm exchange over TPKT/COTP; the attacks are Write Var (force an
# output / setpoint) and PLC Stop (halt the CPU).
S7_SPECS = {
    "S7-READ": {"source": "attacker", "outputs": 4,
                "ops": [{"fn": "read", "note": "S7 Read Var of outputs"},
                        {"fn": "read", "note": "S7 Read Var of a data block"}]},
    "S7-WRITE": {"source": "attacker", "outputs": 4,
                 "ops": [{"fn": "write_output", "value": 255, "note": "force all PLC outputs on"},
                         {"fn": "write_setpoint", "value": 99, "note": "write an unsafe setpoint to DB1"}]},
    "S7-STOP": {"source": "attacker", "outputs": 4,
                "ops": [{"fn": "read", "note": "read CPU state"},
                        {"fn": "plc_stop", "note": "S7 PLC Stop - halt the CPU"}]},
}


# Phase 3 (IIoT, MQTT): a misconfigured broker that accepts anonymous clients.
# The attack is unauthenticated connect + command publish to an actuator topic
# (and telemetry exfiltration by subscribing to the sensor tree).
MQTT_SPECS = {
    "MQTT-ENUM": {"source": "attacker", "allow_anonymous": True,
                  "ops": [{"fn": "connect", "note": "anonymous MQTT connect (no credentials)"},
                          {"fn": "subscribe", "topic": "plant/#", "note": "subscribe to the whole plant tree (telemetry exfiltration)"}]},
    "MQTT-CMD": {"source": "attacker", "allow_anonymous": True,
                 "ops": [{"fn": "connect", "note": "anonymous MQTT connect"},
                         {"fn": "publish", "topic": "plant/pump/cmd", "payload": "ON", "qos": 1, "note": "force the pump ON (unauthorized command)"},
                         {"fn": "publish", "topic": "plant/valve/cmd", "payload": "CLOSE", "note": "shut the discharge valve"}]},
    "MQTT-OUTAGE": {"source": "attacker", "allow_anonymous": True,
                    "ops": [{"fn": "connect", "note": "anonymous MQTT connect"},
                            {"fn": "publish", "topic": "plant/pump/cmd", "payload": "ON", "qos": 1, "note": "force pump ON"},
                            {"fn": "publish", "topic": "plant/valve/cmd", "payload": "CLOSE", "qos": 1, "note": "shut valve - drive the tank to overflow"}]},
}


# Phase 3 (IIoT, OPC-UA): a server left on SecurityPolicy None with anonymous
# access. The attack is an unauthenticated Read of the address space and a Write
# to a command node.
OPCUA_SPECS = {
    "OPC-ENUM": {"source": "attacker", "require_auth": False,
                 "ops": [{"fn": "read", "nodes": ["Pump/Run", "Valve/Open", "Tank/Level", "Pump/Speed", "Station/Name"],
                          "note": "Read the address space over an unauthenticated (None) channel"}]},
    "OPC-WRITE": {"source": "attacker", "require_auth": False,
                  "ops": [{"fn": "read", "nodes": ["Pump/Run", "Tank/Level"], "note": "enumerate the command nodes"},
                          {"fn": "write", "node": "Valve/Open", "type": "bool", "value": False, "note": "write the discharge valve shut (unauthorized)"},
                          {"fn": "write", "node": "Pump/Speed", "type": "int", "value": 100, "note": "write pump speed to maximum"}]},
    "OPC-OUTAGE": {"source": "attacker", "require_auth": False,
                   "ops": [{"fn": "write", "node": "Pump/Run", "type": "bool", "value": True, "note": "force pump ON"},
                           {"fn": "write", "node": "Valve/Open", "type": "bool", "value": False, "note": "shut valve - overflow"}]},
}


# Phase 3 (space segment, CCSDS): an unauthenticated telecommand uplink. The
# attack is telecommand injection against the spacecraft bus.
CCSDS_SPECS = {
    "CCSDS-POLL": {"source": "attacker", "require_auth": False,
                   "ops": [{"fn": "command", "apid": 100, "opcode": 0x00, "note": "telemetry request (enumerate bus state)"}]},
    "CCSDS-SAFE": {"source": "attacker", "require_auth": False,
                   "ops": [{"fn": "command", "apid": 100, "opcode": 0x02, "note": "EXIT_SAFE - leave the protective safe-mode hold"},
                           {"fn": "command", "apid": 100, "opcode": 0x10, "note": "FIRE_THRUSTER outside a controlled slew"}]},
    "CCSDS-OUTAGE": {"source": "attacker", "require_auth": False,
                     "ops": [{"fn": "command", "apid": 100, "opcode": 0x02, "note": "leave safe mode"},
                             {"fn": "command", "apid": 101, "opcode": 0x20, "note": "PAYLOAD_OFF - loss of mission"}]},
}


# Phase 3 (UAV, MAVLink): an unauthenticated control link. The attack is
# command injection against the autopilot.
MAVLINK_SPECS = {
    "MAV-RECON": {"source": "attacker",
                  "ops": [{"fn": "heartbeat", "note": "emit a HEARTBEAT and observe the link"},
                          {"fn": "command", "command": 512, "params": [148, 0, 0, 0, 0, 0, 0], "note": "request autopilt version/capabilities"}]},
    "MAV-DISARM": {"source": "attacker",
                   "ops": [{"fn": "heartbeat", "note": "join the control link"},
                           {"fn": "disarm", "note": "inject COMMAND_LONG ARM_DISARM (disarm) in flight - loss of airframe"}]},
    "MAV-MODE": {"source": "attacker",
                 "ops": [{"fn": "heartbeat", "note": "join the control link"},
                         {"fn": "land", "note": "inject NAV_LAND to force the airframe down"}]},
}


def _build_s7_module(mid, name, techniques, tactic, telemetry, detection):
    spec = S7_SPECS[mid]
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"target_host": "host", "target_port": "port", "rack_slot": "string"},
        "preconditions": ["Range READY", "Siemens S7 PLC simulator target up"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated S7 PLC is ephemeral and reset per run.",
        "detection_notes": detection,
        "live_protocol": "s7comm",
        "execution": {
            "adapter": "s7-sim",
            "outputs": spec["outputs"],
            "source": spec["source"],
            "ops": spec["ops"],
        },
        "signed": True,
    }


def _build_mms_module(mid, name, techniques, tactic, telemetry, detection):
    spec = MMS_SPECS[mid]
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"target_host": "host", "target_port": "port", "domain": "string"},
        "preconditions": ["Range READY", "IEC-61850 MMS controlled-station (IED) simulator up"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated MMS IED is ephemeral and reset per run.",
        "detection_notes": detection,
        "live_protocol": "iec61850-mms",
        "execution": {
            "adapter": "mms-sim",
            "breakers": spec["breakers"],
            "domain": spec["domain"],
            "source": spec["source"],
            "ops": spec["ops"],
        },
        "signed": True,
    }


def _build_goose_module(mid, name, techniques, tactic, telemetry, detection):
    spec = GOOSE_SPECS[mid]
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"interface": "nic", "gocb_ref": "string", "appid": "int"},
        "preconditions": ["Range READY", "IEC-61850 GOOSE protection IED simulator up"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated GOOSE IED is ephemeral and reset per run.",
        "detection_notes": detection,
        "live_protocol": "iec61850-goose",
        "execution": {
            "adapter": "goose-sim",
            "breakers": spec["breakers"],
            "gocb": spec["gocb"],
            "source": spec["source"],
            "ops": spec["ops"],
        },
        "signed": True,
    }


def _build_iec104_module(mid, name, techniques, tactic, telemetry, detection):
    spec = IEC104_SPECS[mid]
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"target_host": "host", "target_port": "port", "common_address": "int"},
        "preconditions": ["Range READY", "IEC-104 controlled-station simulator target up"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated controlled station is ephemeral and reset per run.",
        "detection_notes": detection,
        "live_protocol": "iec104/tcp",
        "execution": {
            "adapter": "iec104-sim",
            "breakers": spec["breakers"],
            "ca": spec["ca"],
            "source": spec["source"],
            "ops": spec["ops"],
        },
        "signed": True,
    }


def _build_dnp3_module(mid, name, techniques, tactic, telemetry, detection):
    spec = DNP3_SPECS[mid]
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"target_host": "host", "target_port": "port", "outstation_addr": "int"},
        "preconditions": ["Range READY", "DNP3 outstation simulator target up"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated outstation is ephemeral and reset per run.",
        "detection_notes": detection,
        "live_protocol": "dnp3/tcp",
        "execution": {
            "adapter": "dnp3-sim",
            "process_model": "substation",
            "breakers": spec["breakers"],
            "source": spec["source"],
            "ops": spec["ops"],
        },
        "signed": True,
    }


def _build_mqtt_module(mid, name, techniques, tactic, telemetry, detection):
    spec = MQTT_SPECS[mid]
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"broker_host": "host", "broker_port": "port", "topic": "string"},
        "preconditions": ["Range READY", "MQTT broker simulator target up"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated broker is ephemeral and reset per run.",
        "detection_notes": detection,
        "live_protocol": "mqtt",
        "execution": {
            "adapter": "mqtt-sim",
            "allow_anonymous": spec.get("allow_anonymous", True),
            "source": spec["source"],
            "ops": spec["ops"],
        },
        "signed": True,
    }


def _build_opcua_module(mid, name, techniques, tactic, telemetry, detection):
    spec = OPCUA_SPECS[mid]
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"target_host": "host", "target_port": "port", "node_id": "string"},
        "preconditions": ["Range READY", "OPC-UA server simulator target up"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated OPC-UA server is ephemeral and reset per run.",
        "detection_notes": detection,
        "live_protocol": "opcua",
        "execution": {
            "adapter": "opcua-sim",
            "require_auth": spec.get("require_auth", False),
            "source": spec["source"],
            "ops": spec["ops"],
        },
        "signed": True,
    }


def _build_ccsds_module(mid, name, techniques, tactic, telemetry, detection):
    spec = CCSDS_SPECS[mid]
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"uplink_host": "host", "uplink_port": "port", "apid": "int"},
        "preconditions": ["Range READY", "Spacecraft-bus simulator target up"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated spacecraft bus is ephemeral and reset per run.",
        "detection_notes": detection,
        "live_protocol": "ccsds",
        "execution": {
            "adapter": "ccsds-sim",
            "require_auth": spec.get("require_auth", False),
            "source": spec["source"],
            "ops": spec["ops"],
        },
        "signed": True,
    }


def _build_mavlink_module(mid, name, techniques, tactic, telemetry, detection):
    spec = MAVLINK_SPECS[mid]
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"link_host": "host", "link_port": "port", "target_system": "int"},
        "preconditions": ["Range READY", "MAVLink autopilot simulator target up"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated autopilot/airframe is ephemeral and reset per run.",
        "detection_notes": detection,
        "live_protocol": "mavlink",
        "execution": {
            "adapter": "mavlink-sim",
            "source": spec["source"],
            "ops": spec["ops"],
        },
        "signed": True,
    }


def build_module(mid, name, techniques, tactic, telemetry, detection, narration):
    if mid in MODBUS_SPECS:
        return _build_modbus_module(mid, name, techniques, tactic, telemetry, detection)
    if mid in MQTT_SPECS:
        return _build_mqtt_module(mid, name, techniques, tactic, telemetry, detection)
    if mid in OPCUA_SPECS:
        return _build_opcua_module(mid, name, techniques, tactic, telemetry, detection)
    if mid in CCSDS_SPECS:
        return _build_ccsds_module(mid, name, techniques, tactic, telemetry, detection)
    if mid in MAVLINK_SPECS:
        return _build_mavlink_module(mid, name, techniques, tactic, telemetry, detection)
    if mid in DNP3_SPECS:
        return _build_dnp3_module(mid, name, techniques, tactic, telemetry, detection)
    if mid in IEC104_SPECS:
        return _build_iec104_module(mid, name, techniques, tactic, telemetry, detection)
    if mid in GOOSE_SPECS:
        return _build_goose_module(mid, name, techniques, tactic, telemetry, detection)
    if mid in MMS_SPECS:
        return _build_mms_module(mid, name, techniques, tactic, telemetry, detection)
    if mid in S7_SPECS:
        return _build_s7_module(mid, name, techniques, tactic, telemetry, detection)
    narration_sh = (
        f"echo '[ICS-SIM] SAFE SIMULATION - no real fieldbus, no real plant';"
        f" echo '[ICS-SIM] tactic: {tactic}';"
        f" echo '[ICS-SIM] technique(s): {', '.join(techniques)}';"
        f" echo '[ICS-SIM] action: {narration}';"
        f" echo '[ICS-SIM] expected defender telemetry: {'; '.join(telemetry)}';"
        f" echo '[ICS-SIM] complete'")
    return {
        "id": f"CR-ICS-{mid}",
        "name": name,
        "version": "1.0.0",
        "technique_ids": techniques,
        "tactic": tactic,
        "platform": "ics",
        "safety_class": "S1",
        "approval": "OT security content reviewer",
        "inputs": {"target_zone": "enum[l0,l1,l2,l3,l3.5]", "protocol": "enum[modbus,dnp3,iec104,iec61850,s7,ethernetip]"},
        "preconditions": ["Range READY", "OT simulation targets healthy"],
        "timeout_seconds": 300,
        "expected_telemetry": telemetry,
        "cleanup": "None required; simulated OT action writes no persistent state.",
        "detection_notes": detection,
        "execution": {
            "adapter": "docker",
            "image": "alpine:3.19",
            "network": "none",
            "cmd": ["sh", "-c", narration_sh],
        },
        "signed": True,
    }


# -------------------------------------------------------------- topologies ---
def _vm(name, zone, os_, image, cpu=2, ram=4):
    return {"name": name, "zone": zone, "os": os_, "image": image, "cpu": cpu, "ram_gb": ram}


ICS_TOPOLOGIES = [
    {
        "id": "TOPO-ICS-WATER",
        "name": "Water/wastewater plant (Purdue L0-L4)",
        "version": "1.0.0",
        "description": "Reference OT range for a water/wastewater site: field sensors and pumps (L0), "
                       "PLCs (L1), HMI/SCADA (L2), historian and engineering workstation (L3), an OT DMZ "
                       "(L3.5) and the enterprise (L4). PLC/HMI are simulators.",
        "vms": [
            _vm("attacker", "red", "linux", "kali-hardened:1.0"),
            _vm("ews", "purdue-l3", "windows", "ews-win-eng:1.0", ram=6),
            _vm("historian", "purdue-l3", "windows", "historian:1.0", ram=6),
            _vm("ot-dmz-jump", "purdue-l3.5", "linux", "jump-host:1.0"),
            _vm("scada-hmi", "purdue-l2", "windows", "scada-hmi-sim:1.0", ram=6),
            _vm("plc-pumps", "purdue-l1", "linux", "plc-sim:1.0"),
            _vm("plc-chem", "purdue-l1", "linux", "plc-sim:1.0"),
            _vm("field-io", "purdue-l0", "linux", "field-io-sim:1.0"),
            _vm("sec-console", "security", "linux", "wazuh-suricata-zeek-ot:1.0", cpu=4, ram=8),
        ],
        "networks": [
            {"name": "enterprise-lan", "type": "isolated", "cidr": "10.40.4.0/24"},
            {"name": "ot-dmz", "type": "isolated", "cidr": "10.40.35.0/24"},
            {"name": "ot-cell", "type": "isolated", "cidr": "10.40.1.0/24"},
            {"name": "mgmt", "type": "control-plane-only", "cidr": "10.99.0.0/24"},
        ],
        "identities": ["operator@plant.local", "engineer@plant.local", "svc-historian@plant.local"],
        "resource_limits": {"total_cpu": 20, "total_ram_gb": 45},
        "egress": "default-deny",
    },
    {
        "id": "TOPO-ICS-POWER",
        "name": "Electrical substation (IEC 61850 / IEC-104)",
        "version": "1.0.0",
        "description": "Reference OT range for an electrical substation: protection relays and RTUs (L1), "
                       "substation SCADA/HMI (L2), engineering workstation and gateway (L3), OT DMZ (L3.5). "
                       "Models the CRASHOVERRIDE/Industroyer target. Relays/RTUs are simulators.",
        "vms": [
            _vm("attacker", "red", "linux", "kali-hardened:1.0"),
            _vm("ews", "purdue-l3", "windows", "ews-win-eng:1.0", ram=6),
            _vm("substation-gw", "purdue-l3.5", "linux", "iec-gateway-sim:1.0"),
            _vm("scada-hmi", "purdue-l2", "windows", "scada-hmi-sim:1.0", ram=6),
            _vm("rtu-104", "purdue-l1", "linux", "rtu-iec104-sim:1.0"),
            _vm("relay-61850", "purdue-l1", "linux", "relay-iec61850-sim:1.0"),
            _vm("sec-console", "security", "linux", "wazuh-suricata-zeek-ot:1.0", cpu=4, ram=8),
        ],
        "networks": [
            {"name": "ot-dmz", "type": "isolated", "cidr": "10.41.35.0/24"},
            {"name": "substation-lan", "type": "isolated", "cidr": "10.41.1.0/24"},
            {"name": "mgmt", "type": "control-plane-only", "cidr": "10.99.0.0/24"},
        ],
        "identities": ["operator@grid.local", "protection-eng@grid.local"],
        "resource_limits": {"total_cpu": 16, "total_ram_gb": 36},
        "egress": "default-deny",
    },
    {
        "id": "TOPO-ICS-MFG",
        "name": "Manufacturing cell with safety system (SIS)",
        "version": "1.0.0",
        "description": "Reference OT range for a manufacturing/process cell including a safety instrumented "
                       "system (SIS): PLCs and a safety controller (L1), HMI (L2), engineering workstation (L3). "
                       "Models the TRITON/TRISIS safety-system target. Controllers are simulators.",
        "vms": [
            _vm("attacker", "red", "linux", "kali-hardened:1.0"),
            _vm("ews", "purdue-l3", "windows", "ews-win-eng:1.0", ram=6),
            _vm("scada-hmi", "purdue-l2", "windows", "scada-hmi-sim:1.0", ram=6),
            _vm("plc-process", "purdue-l1", "linux", "plc-sim:1.0"),
            _vm("sis-controller", "purdue-l1", "linux", "sis-safety-sim:1.0"),
            _vm("sec-console", "security", "linux", "wazuh-suricata-zeek-ot:1.0", cpu=4, ram=8),
        ],
        "networks": [
            {"name": "cell-lan", "type": "isolated", "cidr": "10.42.1.0/24"},
            {"name": "safety-lan", "type": "isolated", "cidr": "10.42.2.0/24"},
            {"name": "mgmt", "type": "control-plane-only", "cidr": "10.99.0.0/24"},
        ],
        "identities": ["operator@mfg.local", "safety-eng@mfg.local"],
        "resource_limits": {"total_cpu": 16, "total_ram_gb": 34},
        "egress": "default-deny",
    },
    {
        "id": "TOPO-ICS-IIOT",
        "name": "Smart-infrastructure IIoT estate (MQTT / OPC-UA)",
        "version": "1.0.0",
        "description": "Reference IIoT range for a smart-infrastructure / building-automation site: field "
                       "sensors and actuators publish and subscribe over an MQTT broker and an OPC-UA server "
                       "that bridge to a SCADA/historian tier. Models the pervasive 'open broker / "
                       "SecurityPolicy None' misconfiguration. Broker, OPC-UA server and devices are simulators.",
        "vms": [
            _vm("attacker", "red", "linux", "kali-hardened:1.0"),
            _vm("iiot-gateway", "purdue-l3.5", "linux", "iiot-gateway-sim:1.0"),
            _vm("mqtt-broker", "purdue-l2", "linux", "mqtt-broker-sim:1.0"),
            _vm("opcua-server", "purdue-l2", "linux", "opcua-server-sim:1.0"),
            _vm("historian", "purdue-l3", "linux", "historian:1.0", ram=6),
            _vm("edge-plc", "purdue-l1", "linux", "plc-sim:1.0"),
            _vm("sec-console", "security", "linux", "wazuh-suricata-zeek-ot:1.0", cpu=4, ram=8),
        ],
        "networks": [
            {"name": "it-lan", "type": "isolated", "cidr": "10.43.4.0/24"},
            {"name": "iiot-dmz", "type": "isolated", "cidr": "10.43.35.0/24"},
            {"name": "iiot-cell", "type": "isolated", "cidr": "10.43.1.0/24"},
            {"name": "mgmt", "type": "control-plane-only", "cidr": "10.99.0.0/24"},
        ],
        "identities": ["operator@site.local", "integrator@site.local", "svc-mqtt@site.local"],
        "resource_limits": {"total_cpu": 16, "total_ram_gb": 34},
        "egress": "default-deny",
    },
    {
        "id": "TOPO-ICS-SPACE",
        "name": "Satellite ground segment (CCSDS telecommand/telemetry)",
        "version": "1.0.0",
        "description": "Reference space-segment range: a mission operations centre and ground station uplink "
                       "telecommands to a spacecraft bus over CCSDS Space Packets and receive telemetry. Models "
                       "unauthenticated telecommand injection on the uplink. Spacecraft bus is a simulator.",
        "vms": [
            _vm("attacker", "red", "linux", "kali-hardened:1.0"),
            _vm("moc", "ground", "linux", "mission-ops-sim:1.0", ram=6),
            _vm("ground-station", "ground", "linux", "ground-station-sim:1.0"),
            _vm("spacecraft-bus", "space", "linux", "spacecraft-bus-sim:1.0"),
            _vm("sec-console", "security", "linux", "wazuh-suricata-zeek-ot:1.0", cpu=4, ram=8),
        ],
        "networks": [
            {"name": "ground-lan", "type": "isolated", "cidr": "10.44.1.0/24"},
            {"name": "uplink", "type": "isolated", "cidr": "10.44.9.0/24"},
            {"name": "mgmt", "type": "control-plane-only", "cidr": "10.99.0.0/24"},
        ],
        "identities": ["operator@moc.local", "flight-dynamics@moc.local"],
        "resource_limits": {"total_cpu": 14, "total_ram_gb": 30},
        "egress": "default-deny",
    },
    {
        "id": "TOPO-ICS-UAV",
        "name": "Unmanned aerial vehicle control link (MAVLink)",
        "version": "1.0.0",
        "description": "Reference UAV range: a ground control station commands an autopilot/airframe over a "
                       "MAVLink link. Models unauthenticated command injection on the control channel "
                       "(arm/disarm, mode change, land). Autopilot and airframe are simulators.",
        "vms": [
            _vm("attacker", "red", "linux", "kali-hardened:1.0"),
            _vm("gcs", "ground", "linux", "gcs-sim:1.0", ram=6),
            _vm("mavlink-router", "ground", "linux", "mavlink-router-sim:1.0"),
            _vm("autopilot", "airframe", "linux", "autopilot-sim:1.0"),
            _vm("sec-console", "security", "linux", "wazuh-suricata-zeek-ot:1.0", cpu=4, ram=8),
        ],
        "networks": [
            {"name": "gcs-lan", "type": "isolated", "cidr": "10.45.1.0/24"},
            {"name": "control-link", "type": "isolated", "cidr": "10.45.9.0/24"},
            {"name": "mgmt", "type": "control-plane-only", "cidr": "10.99.0.0/24"},
        ],
        "identities": ["pilot@gcs.local", "mission-planner@gcs.local"],
        "resource_limits": {"total_cpu": 12, "total_ram_gb": 26},
        "egress": "default-deny",
    },
]


# --------------------------------------------------------------- scenarios ---
def M(mid):
    return f"CR-ICS-{mid}"


# (id, name, sector, difficulty, topology, [module mids], red_obj, blue_obj,
#  overview, [concepts], [quiz (q, [opts], answer_idx, explain)])
_S = [
    ("WATER-UNAUTH", "Unauthorized command: manipulating a water PLC", "water", "beginner", "TOPO-ICS-WATER",
     ["DISCO-001", "COLL-001", "IPC-001", "IPC-002", "IMP-004"],
     "Reach a water PLC and move the process off-normal with an unauthorized command.",
     "Detect the unauthorized write from a non-HMI host and restore safe control.",
     "The foundational OT attack: an unauthorized command message writes a PLC coil/register, moving a "
     "real-world process off-normal. Learn why a write from anything but the HMI is the signal that matters.",
     ["In OT, an unauthorized command message (T0855) is the core sabotage primitive.",
      "The strongest detection is provenance: which host issued the write, not just the value.",
      "Loss of control (T0827) means operator commands no longer move the process."],
     [("What is the clearest sign of an unauthorized OT command?",
       ["A write to a coil/register from a host that is not the HMI", "An operator logging in", "A trend going flat"], 0,
       "Provenance - a control write from a non-HMI host - is the OT tell."),
      ("Which ATT&CK-for-ICS tactic does 'move the process off-normal' belong to?",
       ["Impair Process Control", "Reconnaissance", "Exfiltration"], 0,
       "Changing the physical process via the control system is Impair Process Control.")]),

    ("POWER-CRASHOVERRIDE", "CRASHOVERRIDE: substation protocol attack (live DNP3)", "power", "advanced", "TOPO-ICS-POWER",
     ["IA-002", "LM-001", "DNP-POLL", "DNP-BLOCK", "DNP-OPERATE", "DNP-OUTAGE"],
     "Reach the substation, speak DNP3, and OPERATE breakers to cause an outage.",
     "Spot the cross-boundary access and blocked reporting before loss of availability.",
     "Reconstruct the 2016 Ukraine grid attack pattern: remote access into the substation, then native "
     "protocol control - here as REAL DNP3 frames (class-0 poll, disable reporting, SELECT/OPERATE a breaker "
     "CROB, open feeders). Learn how DNP3 control misuse looks on the wire and in the capture.",
     ["Industroyer spoke grid protocols (incl. DNP3/IEC-104/61850) natively rather than exploiting a CVE.",
      "Blocked reporting messages (T0804) cut operators off before the outage.",
      "Loss of availability (T0826) is the grid-level impact to correlate back to the chain."],
     [("What made CRASHOVERRIDE notable?",
       ["It spoke native grid protocols (IEC-104/61850)", "It used ransomware", "It needed physical access"], 0,
       "It abused legitimate protocol command messages, not a memory-corruption exploit."),
      ("Why block reporting messages before impact?",
       ["To cut operators off from the process state", "To speed up the PLC", "To patch the RTU"], 0,
       "Blocking reporting (T0804) blinds operators so they cannot react to the outage.")]),

    ("MFG-TRITON", "TRITON: attacking the safety instrumented system", "manufacturing", "advanced", "TOPO-ICS-MFG",
     ["IA-001", "LM-001", "COLL-003", "IPC-004", "EVA-002", "IMP-002"],
     "Reach the safety controller and reprogram it so protective trips no longer fire.",
     "Detect the controller reprogramming and the SIS leaving its safe mode.",
     "Reconstruct TRITON/TRISIS: the first malware to target a safety instrumented system. Learn why modifying "
     "controller tasking (T0821) and defeating safety (T0880) is the most dangerous OT outcome.",
     ["A safety instrumented system is the last barrier before physical harm.",
      "Modifying controller tasking/program (T0821/T0889) changes what the plant does.",
      "Loss of safety/protection (T0880/T0837) removes protective trips."],
     [("What did TRITON target that made it uniquely dangerous?",
       ["The safety instrumented system (SIS)", "The email server", "The badge reader"], 0,
       "It attacked the SIS - the last automated safeguard against physical harm."),
      ("Which activity is the deepest OT compromise?",
       ["Reprogramming the controller's logic/tasking", "Scanning the network", "Reading a tag"], 0,
       "Modifying controller tasking/program changes the plant's actual behaviour.")]),

    ("MFG-STUXNET", "Stuxnet pattern: removable media to sabotage", "manufacturing", "advanced", "TOPO-ICS-MFG",
     ["IA-003", "IPC-004", "EVA-001", "IMP-003"],
     "Cross the air gap with removable media and sabotage equipment while the HMI shows normal.",
     "Catch the USB-borne execution and the HMI-vs-ground-truth mismatch.",
     "Reconstruct the Stuxnet pattern: removable media crosses the air gap, the controller is reprogrammed, and "
     "spoofed reporting keeps the HMI showing normal while equipment is driven to damage.",
     ["Air gaps are crossed by removable media (T0847), not the network.",
      "Manipulation of view (T0832) makes the HMI lie while damage occurs.",
      "Damage to property (T0879) is the physical impact."],
     [("How did Stuxnet cross the air gap?",
       ["Removable media (USB)", "A phishing email to the PLC", "A cloud API"], 0,
       "Replication through removable media (T0847) bridged the air-gapped cell."),
      ("Why spoof the HMI during the attack?",
       ["So operators see 'normal' while equipment is harmed", "To train the operator", "To back up data"], 0,
       "Manipulation of view (T0832) hides the real, damaging process state.")]),

    ("POWER-BLACKENERGY", "BlackEnergy: HMI hijack and blind the operator", "power", "intermediate", "TOPO-ICS-POWER",
     ["IA-001", "LM-001", "IRF-001", "EVA-001", "IMP-004"],
     "Phish in, reach the HMI, suppress alarms, and take control from the operator.",
     "Correlate the phish, the alarm suppression, and the loss of control.",
     "Reconstruct the 2015 Ukraine attack pattern: spearphish to foothold, pivot to the HMI, suppress alarms, and "
     "operate breakers while the operator is blinded.",
     ["The 2015 attack began with spearphishing (T0865), not an OT exploit.",
      "Alarm suppression (T0878) blinds the operator before manipulation.",
      "Hands-on-keyboard operation of the HMI is a recurring OT attack style."],
     [("How did the 2015 Ukraine grid attack begin?",
       ["Spearphishing the IT network", "A zero-day in the PLC", "A supply-chain implant"], 0,
       "Initial access was spearphishing (T0865); OT was reached by pivoting."),
      ("What does alarm suppression achieve for the attacker?",
       ["The operator does not see the attack in time", "Faster PLC scan time", "Encrypted traffic"], 0,
       "Suppressed alarms (T0878) delay operator response.")]),

    ("WATER-RECON-THEFT", "OT reconnaissance and logic theft", "water", "beginner", "TOPO-ICS-WATER",
     ["DISCO-001", "DISCO-002", "COLL-001", "COLL-003", "IMP-005"],
     "Map the OT network, enumerate tags, and steal the control logic.",
     "Detect passive sniffing, tag enumeration, and the program upload.",
     "Not every OT attack ends in sabotage. Here the goal is intelligence: enumerate points and tags, upload the "
     "PLC program, and exfiltrate proprietary process data for a future operation.",
     ["Discovery in OT means assets, connections, points and tags (T0840/T0861).",
      "A program upload (T0845) steals the control logic itself.",
      "Theft of operational information (T0882) is a quiet but serious impact."],
     [("What does enumerating 'points and tags' give an attacker?",
       ["A map of the process to manipulate later", "Admin on the HMI", "A firmware update"], 0,
       "Point/tag identification (T0861) maps the controlled process."),
      ("Uploading the PLC program lets the attacker...",
       ["Study and later sabotage the control logic", "Reboot the historian", "Patch the relay"], 0,
       "Program upload (T0845) captures the logic for analysis.")]),

    ("GENERIC-PURDUE-PIVOT", "IT-to-OT pivot across the Purdue boundary", "cross-sector", "intermediate", "TOPO-ICS-WATER",
     ["IA-004", "LM-001", "LM-002", "C2-001", "IPC-001"],
     "Cross from IT into the OT cell and issue a control command.",
     "Detect the Purdue-boundary crossing and the first unauthorized write.",
     "The Purdue model exists to keep IT and OT apart. This drill walks a realistic boundary crossing - exposed "
     "device, valid-account pivot, tool transfer, OT-protocol C2 - ending in a control command.",
     ["The Purdue model segments IT (L4/5) from OT (L0-L3) with a DMZ (L3.5).",
      "Most OT intrusions pivot through valid accounts (T0859), not exploits.",
      "The boundary crossing itself is the highest-value detection point."],
     [("What is the OT DMZ (Purdue Level 3.5) for?",
       ["Brokering IT<->OT traffic so they never connect directly", "Running the PLCs", "Hosting email"], 0,
       "L3.5 is the enforced buffer between enterprise and control networks."),
      ("Where is the best place to detect an IT->OT intrusion?",
       ["At the Purdue boundary crossing", "On the public website", "In the badge system"], 0,
       "The cross-zone session into OT is the pivotal, high-signal event.")]),

    ("WATER-ALARM-BLIND", "Alarm suppression and denial of view", "water", "intermediate", "TOPO-ICS-WATER",
     ["LM-001", "IRF-001", "EVA-001", "IRF-002", "IMP-004"],
     "Blind the operator by suppressing alarms and spoofing the view, then take control.",
     "Spot the alarm-config change and the HMI-vs-ground-truth divergence.",
     "Attackers routinely blind the operator before acting. This drill chains alarm suppression, reporting blocks, "
     "and spoofed values so the operator cannot see or react to the manipulation.",
     ["Modifying alarm settings (T0838) and suppressing alarms (T0878) blind operators.",
      "Denial/loss of view comes from spoofed reporting (T0856) and blocked messages (T0804).",
      "Ground-truth comparison is the defender's counter to a lying HMI."],
     [("Why suppress alarms and spoof the view together?",
       ["So the operator neither sees nor is warned of the attack", "To speed up polling", "To save disk"], 0,
       "Combined, they remove both the warning and the visible evidence."),
      ("How does a defender counter a spoofed HMI?",
       ["Compare HMI values against independent ground truth", "Reboot the HMI", "Trust the trend line"], 0,
       "Independent ground truth exposes manipulation of view.")]),

    ("POWER-FIRMWARE-IMPLANT", "Firmware implant and persistence on a relay", "power", "advanced", "TOPO-ICS-POWER",
     ["IA-002", "LM-001", "PER-001", "EVA-002", "IRF-003"],
     "Implant malicious firmware on a protection relay and persist across reboots.",
     "Detect firmware drift and the integrity failure on the relay.",
     "Durable OT persistence lives in firmware. This drill flashes a malicious module/system firmware to a relay, "
     "hides it with a rootkit, and survives restarts - the hardest foothold to find and remove.",
     ["Firmware (T0839/T0857) is durable persistence that survives reimaging the EWS.",
      "A controller rootkit (T0851) hides malicious logic from the engineer.",
      "Firmware version/checksum drift is the detection anchor."],
     [("Why is firmware a favoured OT persistence location?",
       ["It survives reboots and EWS reimaging", "It is easy to patch", "It is on the internet"], 0,
       "Firmware persistence (T0839/T0857) outlives host cleanup."),
      ("What is the detection anchor for a firmware implant?",
       ["Firmware version/checksum drift", "A new email rule", "A DNS query"], 0,
       "Integrity/version drift on the controller flags the implant.")]),

    ("MFG-BRUTE-IO", "Brute-force I/O to force an effect", "manufacturing", "intermediate", "TOPO-ICS-MFG",
     ["LM-001", "COLL-001", "IPC-005", "IPC-003", "IMP-004"],
     "Hunt for an exploitable I/O point by brute force and seize control.",
     "Detect rapid I/O toggling and actuator chatter before damage.",
     "When the attacker lacks the logic, they probe it: brute-forcing I/O points to find one that produces an "
     "effect, then manipulating control. Noisy, but effective against weakly monitored cells.",
     ["Brute force I/O (T0806) toggles points to discover an effect.",
      "Manipulation of control (T0831) follows once a useful point is found.",
      "Rapid I/O chatter is a loud, catchable signal."],
     [("What does 'brute force I/O' look like on the wire?",
       ["Rapid toggling of I/O points / actuator chatter", "A single login", "A slow file copy"], 0,
       "Brute force I/O (T0806) produces rapid, abnormal point activity."),
      ("Why is brute-force I/O risky for the attacker?",
       ["It is noisy and easily detected if monitored", "It is undetectable", "It patches the PLC"], 0,
       "The point activity is loud - a well-monitored cell will see it.")]),

    ("POWER-DESTRUCTIVE", "Destructive wiper against EWS and historian", "power", "advanced", "TOPO-ICS-POWER",
     ["IA-002", "LM-001", "IRF-004", "IRF-002", "IMP-001"],
     "Wipe the engineering workstation and historian to hamper control and recovery.",
     "Detect mass deletion and the historian gap; preserve recovery capability.",
     "The Industroyer tail: after the outage, a wiper destroys the EWS and historian to slow recovery. Learn why "
     "OT recovery (backups, offline logic copies) is a defensive control, not just an IT one.",
     ["Data destruction (T0809) targets the EWS/historian to impede recovery.",
      "Loss of availability (T0826) plus destroyed tooling extends the outage.",
      "Offline logic/firmware backups are the recovery control that matters in OT."],
     [("Why wipe the EWS and historian after an outage?",
       ["To slow detection and recovery", "To speed up the PLC", "To patch relays"], 0,
       "Destroying tooling/records (T0809) hampers investigation and restoration."),
      ("What limits the damage of an OT wiper?",
       ["Offline backups of logic/firmware and configs", "A faster HMI", "More alarms"], 0,
       "Recoverability (offline copies) is the OT counter to destruction.")]),

    ("WATER-MITM", "Adversary-in-the-middle on the control channel", "water", "intermediate", "TOPO-ICS-WATER",
     ["LM-001", "COLL-002", "EVA-001", "IPC-001", "IMP-004"],
     "Insert a MITM on the HMI<->PLC link to read and inject commands.",
     "Detect the ARP/MAC anomalies and the injected command.",
     "A MITM on the control channel gives the attacker both eyes and hands: read process state and inject commands "
     "while feeding the operator a spoofed view. A classic OT collection-plus-impact chain.",
     ["Adversary-in-the-middle (T0830) on the HMI/PLC link enables view and command control.",
      "ARP anomalies and duplicated MACs on the OT LAN are the network tell.",
      "MITM pairs naturally with spoofed reporting (T0856) and unauthorized commands (T0855)."],
     [("What does a MITM on the HMI<->PLC link give the attacker?",
       ["Both read access and command injection", "Only read access", "Only a reboot"], 0,
       "AiTM (T0830) yields eyes (view) and hands (commands)."),
      ("A network sign of OT MITM is...",
       ["ARP anomalies / duplicated MAC on the OT LAN", "A new user account", "A DNS TXT record"], 0,
       "Layer-2 anomalies betray the man in the middle.")]),

    ("GENERIC-REMOTE-DEVICE", "Internet-exposed controller takeover", "cross-sector", "beginner", "TOPO-ICS-WATER",
     ["IA-004", "DISCO-001", "COLL-001", "IPC-001", "IMP-004"],
     "Reach an internet-exposed PLC directly and issue a command - no IT foothold.",
     "Detect inbound traffic to a controller that should never face the internet.",
     "Thousands of PLCs are reachable from the internet with no authentication. This drill shows the shortest OT "
     "kill chain: find the exposed device, enumerate it, and command it - and why exposure is the root cause.",
     ["Internet-accessible devices (T0883) collapse the kill chain to a few steps.",
      "No IT compromise is needed when the controller itself is exposed.",
      "The fix is exposure management: controllers must never face the internet."],
     [("Why are internet-exposed PLCs so dangerous?",
       ["They can be commanded with no IT foothold", "They are faster", "They have better logs"], 0,
       "Direct exposure (T0883) removes every intermediate step."),
      ("What is the root-cause fix?",
       ["Remove controller exposure to the internet", "Add more alarms", "Rotate HMI wallpaper"], 0,
       "Exposure management - no controller should face the internet.")]),

    ("POWER-DNP3-BREAKER", "DNP3 substation: trip the breakers (live protocol)", "power", "advanced", "TOPO-ICS-POWER",
     ["DNP-POLL", "DNP-OPERATE", "DNP-RESTART", "DNP-OUTAGE"],
     "Poll the outstation, then SELECT/OPERATE breaker CROBs over real DNP3 to black out the feeders.",
     "Detect DNP3 control (OPERATE/COLD RESTART) from a non-master host and the breaker trips.",
     "A focused, hands-on DNP3 drill. Every step is a genuine DNP3/TCP frame against a simulated outstation: "
     "an integrity poll, a SELECT-then-OPERATE of a breaker control relay output block (CROB), a cold restart, "
     "and feeder trips that collapse the bus. The capture opens in Wireshark and dissects as DNP3.",
     ["DNP3's SELECT-then-OPERATE of a CROB (g12v1) is how a breaker is commanded - and sabotaged (T0855).",
      "Control provenance is everything: an OPERATE or COLD RESTART from a non-master host is the red flag.",
      "Tripping feeders de-energizes the bus - loss of availability (T0826), the CRASHOVERRIDE outcome."],
     [("What DNP3 sequence commands a breaker?",
       ["SELECT then OPERATE a control relay output block (CROB)", "A single READ", "A cold restart"], 0,
       "SELECT arms the control, OPERATE actuates it - the CROB operate is the breaker command."),
      ("What is the clearest DNP3 red flag?",
       ["An OPERATE/COLD RESTART from a host that is not the master", "A class-0 poll", "A link-status request"], 0,
       "Control provenance - actuation from a non-master source - is the OT tell.")]),

    ("POWER-IEC104-BREAKER", "IEC-104 substation: command the breakers (live protocol)", "power", "advanced", "TOPO-ICS-POWER",
     ["I104-POLL", "I104-OPERATE", "I104-OUTAGE"],
     "Interrogate the station over IEC-104, then issue control-direction commands to open the feeders.",
     "Detect IEC-104 control commands (C_DC) from a non-controlling station and the breaker opens.",
     "A focused, hands-on IEC 60870-5-104 drill - the other grid protocol Industroyer spoke. Every step is a real "
     "IEC-104/TCP frame against a simulated controlled station: the STARTDT handshake, a station interrogation "
     "(C_IC), and control-direction double commands (C_DC) that open feeder breakers and collapse the bus. The "
     "capture opens in Wireshark and dissects as IEC-104.",
     ["IEC-104 carries control over I-format frames; STARTDT/STOPDT (U-format) start and stop data transfer.",
      "A control-direction command (C_SC/C_DC) to a breaker point is how it is operated - and sabotaged (T0855).",
      "Command provenance is the tell: a control command from a non-controlling station is the red flag."],
     [("What IEC-104 message operates a breaker?",
       ["A control-direction command (C_SC/C_DC) to the breaker's information object", "A STARTDT frame", "An S-format ack"], 0,
       "Single/double commands (C_SC/C_DC) in the control direction actuate the point."),
      ("What is the clearest IEC-104 red flag?",
       ["A control command (C_DC/C_SC) from a non-controlling station", "A station interrogation", "A TESTFR frame"], 0,
       "Control provenance - actuation from an unexpected station - is the OT tell.")]),

    ("POWER-IEC61850-GOOSE", "IEC-61850 GOOSE spoofing: forge the protection trips", "power", "advanced", "TOPO-ICS-POWER",
     ["G61-SNIFF", "G61-SPOOF", "G61-OUTAGE"],
     "Sniff the GOOSE protection stream, then publish forged GOOSE frames with a higher stNum to trip the breakers.",
     "Detect the duplicate gocbRef / stNum jump from an unexpected publisher and the forged trips.",
     "A focused, hands-on IEC-61850 GOOSE drill. GOOSE is the fast layer-2 publish/subscribe protocol that "
     "carries protection trips between substation IEDs. Every step is a real GOOSE frame (EtherType 0x88B8, "
     "BER-encoded goosePdu): first a passive sniff to learn the control block, then forged frames with a "
     "manipulated state number (stNum) that subscribers accept over the legitimate publisher - opening the "
     "breakers and collapsing the bus. The capture dissects as GOOSE in Wireshark.",
     ["GOOSE carries protection signals as fast layer-2 multicast; subscribers trust the highest stNum they see.",
      "GOOSE spoofing forges a frame with a higher stNum for the same gocbRef, overriding the real IED (T0856).",
      "The tell is a stNum jump or a duplicate gocbRef from a second (attacker) publisher/MAC."],
     [("Why does a forged GOOSE with a higher stNum win?",
       ["Subscribers treat the highest stNum as the newest state and act on it", "GOOSE uses TCP retransmission", "It is encrypted"], 0,
       "A higher stNum signals a new state; subscribers act on it over the stale legitimate stream."),
      ("What is the clearest sign of GOOSE spoofing?",
       ["A stNum jump / duplicate gocbRef from an unexpected publisher (MAC)", "A single heartbeat frame", "A TCP SYN"], 0,
       "Two publishers for one gocbRef, or an abnormal stNum jump, betrays the forged frame.")]),

    ("POWER-IEC61850-MMS", "IEC-61850 MMS: command the breakers (live protocol)", "power", "advanced", "TOPO-ICS-POWER",
     ["MMS-POLL", "MMS-OPERATE", "MMS-OUTAGE"],
     "Enumerate the IED over MMS, then Write the breaker control objects (Oper) to open the feeders.",
     "Detect MMS control Writes (to CO$Pos$Oper) from a non-client station and the breaker opens.",
     "A focused, hands-on IEC-61850 MMS drill - the client/server companion to GOOSE and the protocol Industroyer "
     "used to command breakers. Every step is a real MMS exchange over TPKT/COTP (port 102): the COTP handshake and "
     "MMS initiate, getNameList/Read to map the IED, and a direct-operate Write to a breaker's Oper attribute that "
     "opens the feeders and collapses the bus. The transport dissects as COTP/MMS in Wireshark.",
     ["MMS is IEC-61850's client/server stack over TPKT/COTP; control is a Write to a control object's Oper attribute.",
      "A direct-operate is an MMS Write with ctlVal to CO$Pos$Oper - the breaker command, and the sabotage primitive (T0855).",
      "Command provenance is the tell: a control Write from a station that is not the SCADA client is the red flag."],
     [("How is a breaker commanded over IEC-61850 MMS?",
       ["An MMS Write to the control object's Oper attribute (ctlVal)", "A getNameList request", "A GOOSE heartbeat"], 0,
       "Control is a Write to CO$Pos$Oper (direct-operate), or Select-before-Operate via SBOw then Oper."),
      ("What is the clearest MMS red flag?",
       ["A control Write (to Oper) from a non-client station", "A Read of stVal", "The COTP handshake"], 0,
       "Control provenance - a Write to a control object from an unexpected station - is the OT tell.")]),

    ("MFG-S7-CELL", "S7comm: manipulate and halt a Siemens PLC (live protocol)", "manufacturing", "advanced", "TOPO-ICS-MFG",
     ["S7-READ", "S7-WRITE", "S7-STOP"],
     "Read the S7 PLC, force its outputs and change a setpoint, then PLC-Stop the CPU.",
     "Detect S7 Write Var / PLC Stop from a non-engineering host and the CPU halt.",
     "A focused, hands-on S7comm drill - the Siemens PLC protocol Stuxnet targeted. Every step is a real S7comm "
     "exchange over TPKT/COTP (port 102): the COTP handshake and S7 Setup Communication, Read Var to enumerate the "
     "PLC, Write Var to force an output and change a setpoint, and a PLC Stop that halts the CPU and the process. "
     "The transport dissects as COTP/S7comm in Wireshark.",
     ["S7comm rides TPKT/COTP; control is a Write Var to an output/data block, addressed by area + DB + offset.",
      "Forcing an output or changing a setpoint from a non-engineering host manipulates the process (T0855/T0836).",
      "A PLC Stop halts the CPU - a direct denial of control and availability (T0816)."],
     [("How is a Siemens S7 PLC's output forced over the network?",
       ["An S7 Write Var to the output (Q) area", "A GOOSE frame", "A DNS query"], 0,
       "Write Var to the Q (output) area forces the actuator; Write Var to a DB changes stored values."),
      ("What does an S7 PLC Stop achieve for the attacker?",
       ["It halts the CPU - the process stops (loss of availability)", "It speeds up the scan", "It reads a tag"], 0,
       "PLC Stop is a denial of control/availability - the CPU and process halt.")]),

    ("MFG-SUPPLY-PIVOT", "Engineering workstation to controller program download", "manufacturing", "intermediate", "TOPO-ICS-MFG",
     ["IA-001", "EXE-001", "PE-001", "LM-002", "IPC-004"],
     "Own the EWS, escalate, and push a malicious program to the controller.",
     "Detect EWS compromise and the out-of-window program download.",
     "The engineering workstation is the keys to the kingdom in OT. This drill owns the EWS, escalates to engineer "
     "rights, and downloads a modified program to the controller - the most common path to deep OT compromise.",
     ["The EWS is the highest-value host in OT: it programs the controllers.",
      "Program download outside a change window (T0843/T0889) is the key signal.",
      "Protecting and monitoring the EWS is the single highest-leverage OT control."],
     [("Why is the engineering workstation the key OT target?",
       ["It can program the controllers", "It hosts email", "It runs the website"], 0,
       "The EWS is how controller logic is written - owning it owns the process."),
      ("What is the signal of a malicious program download?",
       ["A controller program change outside a change window", "A login at 9am", "A backup job"], 0,
       "Out-of-window program/tasking changes (T0843/T0889) are the tell.")]),

    ("IIOT-OPEN-BROKER", "Open MQTT broker: anonymous command injection (live MQTT)", "iiot", "beginner", "TOPO-ICS-IIOT",
     ["MQTT-ENUM", "MQTT-CMD", "MQTT-OUTAGE"],
     "Connect anonymously to the MQTT broker and command the pump station to overflow.",
     "Detect the anonymous connection and the unauthorized command publish, and restore safe control.",
     "The most common IIoT failure: an MQTT broker that accepts anonymous clients. This drill connects with no "
     "credentials, subscribes to the whole plant tree (telemetry exfiltration), then PUBLISHes real commands to "
     "the pump and valve topics - as genuine MQTT frames - driving the tank to overflow.",
     ["An open MQTT broker lets anyone read all telemetry and command any actuator.",
      "The detection is provenance + authentication: an anonymous client publishing to a command topic.",
      "Broker hardening (auth, ACLs, TLS) removes the entire attack class."],
     [("What makes an MQTT broker dangerous by default?",
       ["It accepts anonymous connections and has no topic ACLs", "It uses TCP", "It publishes JSON"], 0,
       "Anonymous access with no ACLs lets anyone subscribe to and command every topic."),
      ("What is the clearest sign of an IIoT command-injection attack?",
       ["A command PUBLISH to an actuator topic from an unauthorized client", "A sensor reading", "A keepalive PINGREQ"], 0,
       "A command publish from a client that should never issue commands is the tell.")]),

    ("IIOT-OPCUA-NONE", "OPC-UA SecurityPolicy None: unauthenticated write (live OPC-UA)", "iiot", "intermediate", "TOPO-ICS-IIOT",
     ["OPC-ENUM", "OPC-WRITE", "OPC-OUTAGE"],
     "Open an OPC-UA channel with no security and Write a command node to move the process.",
     "Detect the None-policy channel and the unauthenticated Write to a command node.",
     "OPC-UA is the convergence protocol of modern OT/IIoT, and its security is optional. This drill opens a real "
     "OPC-UA binary channel on SecurityPolicy None, Reads the address space, then Writes command nodes - genuine "
     "OPC-UA frames - to drive the tank to overflow.",
     ["OPC-UA on SecurityPolicy None with anonymous access means no authentication at all.",
      "A Write to a command node over such a channel is the sabotage primitive.",
      "Requiring Sign&Encrypt and a user token removes the attack."],
     [("What is the OPC-UA misconfiguration being exploited?",
       ["SecurityPolicy None with anonymous access", "A long node id", "Reading the Server object"], 0,
       "None policy + anonymous means the channel is unauthenticated and unencrypted."),
      ("Which OPC-UA service actually moves the process?",
       ["Write (to a command node)", "Browse", "Read"], 0,
       "Write changes a node's value; a Write to a command node changes the plant.")]),

    ("SPACE-TC-INJECT", "CCSDS telecommand injection on an open uplink (live CCSDS)", "space", "advanced", "TOPO-ICS-SPACE",
     ["CCSDS-POLL", "CCSDS-SAFE", "CCSDS-OUTAGE"],
     "Reach the uplink and inject CCSDS telecommands to leave safe mode and power off the payload.",
     "Detect telecommands from an unauthorized ground station and the resulting loss of mission.",
     "Spacecraft command links frequently authenticate the ground station network but not the telecommand packet. "
     "This drill uplinks real CCSDS Space Packets - a telemetry request, EXIT_SAFE + FIRE_THRUSTER, then "
     "PAYLOAD_OFF - moving real bus state to a loss of mission.",
     ["CCSDS Space Packets carry no authentication of their own; the uplink is the trust boundary.",
      "Leaving safe mode and firing a thruster via injected telecommand disturbs attitude.",
      "Powering off the payload is a direct loss of mission."],
     [("Why is telecommand injection feasible on many space links?",
       ["The packet itself is unauthenticated; only the uplink is trusted", "CCSDS encrypts every packet", "The bus ignores commands"], 0,
       "Without packet authentication, anyone who reaches the uplink can command the bus."),
      ("What is the loss-of-mission telecommand in this drill?",
       ["PAYLOAD_OFF", "a telemetry request", "ENTER_SAFE"], 0,
       "Powering the payload off ends the mission even if the bus is otherwise healthy.")]),

    ("UAV-MAVLINK-HIJACK", "MAVLink command injection: disarm in flight (live MAVLink)", "uav", "advanced", "TOPO-ICS-UAV",
     ["MAV-RECON", "MAV-DISARM", "MAV-MODE"],
     "Join the unauthenticated MAVLink link and inject a disarm/land to bring the airframe down.",
     "Detect the rogue command source on the control link and the in-flight disarm.",
     "Most drones fly an unauthenticated MAVLink link. This drill joins the link, enumerates the airframe, then "
     "injects real MAVLink COMMAND_LONG frames - an in-flight disarm and a forced land - with correct X.25 "
     "checksums, taking the airframe down.",
     ["MAVLink links are usually unauthenticated: any station on the link can command the vehicle.",
      "An injected disarm while airborne cuts the motors - immediate loss of the airframe.",
      "Signing (MAVLink2 message signing) or a link-layer tunnel removes the injection."],
     [("Why can a MAVLink link be hijacked?",
       ["The link is unauthenticated - any station can inject valid commands", "The CRC is secret", "It uses UDP only"], 0,
       "Without message signing, a valid-looking command from any station is obeyed."),
      ("What is the most destructive injected command in flight?",
       ["Disarm (ARM_DISARM with param1=0)", "Request capabilities", "Heartbeat"], 0,
       "Disarming in flight cuts the motors and the airframe falls.")]),
]


def build_scenario(sid, name, sector, difficulty, topology, module_mids,
                   red_obj, blue_obj, overview, concepts, quiz):
    module_ids = [M(m) for m in module_mids]
    techniques = []
    for m in module_mids:
        for mod in _M:
            if mod[0] == m:
                for t in mod[2]:
                    if t not in techniques:
                        techniques.append(t)
    steps = []
    for m in module_mids:
        for mod in _M:
            if mod[0] == m:
                steps.append({
                    "title": mod[1],
                    "module_id": M(m),
                    "instructions": f"Run the simulated step: {mod[6]}.",
                    "observe": f"Expected telemetry: {'; '.join(mod[4])}.",
                })
    return {
        "id": f"CR-ICS-S-{sid}",
        "name": name,
        "version": "1.0.0",
        "mode": "red-blue",
        "difficulty": difficulty,
        "duration_min": [60, 120],
        "topology_id": topology,
        "sector": sector,
        "matrix": "ics",
        # Sectors the Phase-2 virtual-PLC tier can host live (CR_VPLC_ENABLED).
        # When the tier is on, these ranges get a persistent soft PLC whose
        # physics evolve after an attacker's write; otherwise they fall back to
        # the Phase-1 ephemeral sims. Harmless metadata when the tier is off.
        "requires_ot_sim": sector in ("water", "wastewater"),
        "team_objective": f"{red_obj}  Blue: {blue_obj}",
        "technique_ids": techniques,
        "module_ids": module_ids,
        "objectives": [
            {"role": "red", "text": red_obj, "points": 40},
            {"role": "blue", "text": blue_obj, "points": 60},
        ],
        "injects": [
            {"at_min": 15, "type": "ops-report", "text": "Control-room operator reports an unexpected process reading."},
            {"at_min": 40, "type": "escalation", "text": "Shift supervisor escalates a possible safety concern."},
            {"at_min": 55, "type": "hint", "text": "Optional hint: compare HMI values against independent ground truth and check command provenance."},
        ],
        "expected_evidence": [
            "OT network capture", "EWS/HMI host events", "controller program/parameter state",
            "alarm/reporting state", "command provenance", "case actions",
        ],
        "safety_class": "S1",
        "learning": {
            "overview": overview,
            "concepts": concepts,
            "steps": steps,
            "quiz": [
                {"q": q, "options": opts, "answer": ans, "explain": exp}
                for (q, opts, ans, exp) in quiz
            ],
        },
    }


# ------------------------------------------------------------------ emit -----
def main():
    tactics = [
        {"tactic": t, "attack": a, "lab_behavior": lb, "expected_evidence": ev, "matrix": "ics"}
        for (t, a, lb, ev) in ICS_TACTICS
    ]
    modules = [build_module(*m) for m in _M]
    scenarios = [build_scenario(*s) for s in _S]

    # Framework overlay: every technique used, mapped via its tactic's defaults.
    tech_to_tactic = {}
    for m in _M:
        for t in m[2]:
            tech_to_tactic[t] = m[3]
    fw_techniques = {}
    for tech, tactic in sorted(tech_to_tactic.items()):
        nist, nice, cis, cae = _FW[tactic]
        fw_techniques[tech] = {
            "tactic": tactic, "matrix": "ics",
            "nist_csf": nist, "nice": nice, "cis": cis, "cae": cae,
        }
    frameworks_overlay = {
        "_note": "ATT&CK for ICS (T0xxx) crosswalk overlay, merged into frameworks().techniques.",
        "techniques": fw_techniques,
    }

    out = {
        "tactics.ics.json": tactics,
        "topologies.ics.json": ICS_TOPOLOGIES,
        "modules.ics.json": modules,
        "scenarios.ics.json": scenarios,
        "frameworks.ics.json": frameworks_overlay,
    }
    for fname, data in out.items():
        path = os.path.join(SEED, fname)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1, ensure_ascii=False)
            fh.write("\n")
        n = len(data) if isinstance(data, list) else len(data.get("techniques", data))
        print(f"wrote {fname}: {n} entries")
    print(f"\nICS tactics: {len(tactics)}  modules: {len(modules)}  "
          f"scenarios: {len(scenarios)}  technique maps: {len(fw_techniques)}")


if __name__ == "__main__":
    main()
