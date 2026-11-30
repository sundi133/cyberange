"""OT protocol simulation (Phase 1).

A standard-library implementation of real industrial protocols and the field
devices that speak them, so OT attack modules produce genuine protocol frames
and a real packet capture instead of narrated text - without adding a crypto or
protocol dependency to the control plane, and without needing OT hardware.

Today this covers Modbus/TCP (the most widely deployed OT protocol) with a small
process model, plus a pcap writer so the exchange opens in Wireshark and
dissects as Modbus. DNP3 / IEC-104 / IEC-61850 / S7 are the remainder of Phase 1
(see OT_SCADA_ROADMAP.md).
"""

from . import modbus, pcap  # noqa: F401
