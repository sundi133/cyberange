"""OT protocol simulation (Phase 1).

A standard-library implementation of real industrial protocols and the field
devices that speak them, so OT attack modules produce genuine protocol frames
and a real packet capture instead of narrated text - without adding a crypto or
protocol dependency to the control plane, and without needing OT hardware.

Today this covers Modbus/TCP (water-plant PLC), DNP3, IEC 60870-5-104 and
IEC 61850 GOOSE (electric substation) - each with a process model - plus a pcap
writer so each exchange opens in Wireshark and dissects as the right protocol.
IEC-61850 MMS and S7 are the remainder of Phase 1 (see OT_SCADA_ROADMAP.md).
"""

from . import dnp3, goose, iec104, modbus, pcap  # noqa: F401
