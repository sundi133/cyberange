"""OT protocol simulation (Phase 1).

A standard-library implementation of real industrial protocols and the field
devices that speak them, so OT attack modules produce genuine protocol frames
and a real packet capture instead of narrated text - without adding a crypto or
protocol dependency to the control plane, and without needing OT hardware.

Today this covers Modbus/TCP (water-plant PLC), DNP3, IEC 60870-5-104 and
IEC 61850 GOOSE + MMS (electric substation), and S7comm (Siemens, manufacturing)
- each with a process model - plus a pcap writer so each exchange opens in
Wireshark and dissects as the right protocol. All protocol-expressible OT
techniques in the pack now run live (see OT_SCADA_ROADMAP.md).

Phase 2 (vplc) adds a *persistent* soft PLC per range: a live Modbus endpoint
with a continuous physics loop, so an attacker's write stays and the process
evolves off-normal in real time. It is off by default (CR_VPLC_ENABLED).
"""

from . import (  # noqa: F401
    ccsds, dnp3, goose, iec104, mavlink, mms, modbus, mqtt, opcua, pcap, s7, vplc,
)
