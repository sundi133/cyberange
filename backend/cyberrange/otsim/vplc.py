"""Virtual PLC tier (Phase 2) - a persistent soft PLC with live process physics.

Phase 1 ran each OT attack against an ephemeral protocol server that lived only
for the duration of one module. The virtual-PLC tier is the hands-on step: a
**persistent** soft PLC per range that

  * speaks a real protocol (Modbus/TCP) the whole time the range is up,
  * runs a **continuous physics loop** in the background (the tank fills and
    drains on its own according to the pump/valve state), and
  * **keeps its state** across module executions - so an attacker's write lands
    and stays, the physics carry the process off-normal over the next seconds,
    and an HMI readout shows the physical consequence evolving in real time.

A range reset rolls the PLC back to a clean process state. This is still pure
standard library and loopback-only; no OT hardware. It is off by default and
enabled per deployment (CR_VPLC_ENABLED) so nothing changes for installs that do
not want it.

v1 covers the **water/wastewater** sector over Modbus (the richest live physics);
the substation and manufacturing sectors run against the Phase-1 ephemeral sims
and are an incremental extension of this tier.
"""

from __future__ import annotations

import threading
import time

from . import modbus

SUPPORTED_SECTORS = ("water", "wastewater")


class VirtualPlc:
    """A persistent soft PLC: a process model + a live Modbus server + a physics
    thread that evolves the process continuously."""

    def __init__(self, sector: str = "water", *, tick_s: float = 1.0,
                 host: str = "127.0.0.1"):
        self.sector = sector
        self.tick_s = max(0.02, tick_s)
        self.host = host
        self.port = 0
        self._model = self._build_model(sector)
        self._server = modbus.ModbusServer(self._model.store,
                                           on_write=self._model.on_write, host=host)
        self._thread = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.started_at = None

    @staticmethod
    def _build_model(sector: str):
        if sector in SUPPORTED_SECTORS:
            return modbus.WaterPlantModel()
        raise ValueError(f"virtual PLC sector not supported yet: {sector}")

    def start(self):
        self.host, self.port = self._server.start()
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._physics, daemon=True)
        self._thread.start()
        return self.host, self.port

    def endpoint(self):
        return (self.host, self.port)

    def _physics(self):
        while not self._stop.is_set():
            with self._lock:
                self._model.step(1)
            self._stop.wait(self.tick_s)

    def snapshot(self) -> dict:
        with self._lock:
            snap = self._model.snapshot()
        snap["sector"] = self.sector
        snap["endpoint"] = f"{self.host}:{self.port}"
        snap["protocol"] = "modbus/tcp"
        snap["uptime_s"] = round(time.time() - self.started_at, 1) if self.started_at else 0
        return snap

    def reset(self):
        """Roll the process back to a clean state, keeping the same endpoint."""
        with self._lock:
            fresh = self._build_model(self.sector)
            self._model = fresh
            self._server.store = fresh.store
            self._server.on_write = fresh.on_write

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)
        self._server.stop()


class VirtualPlcManager:
    """Per-range registry of virtual PLCs. Enabled per deployment; when off, it
    simply provisions nothing and the OT modules use the Phase-1 ephemeral sims."""

    def __init__(self, enabled: bool = False, *, tick_s: float = 1.0):
        self.enabled = enabled
        self.tick_s = tick_s
        self._plcs: dict[str, VirtualPlc] = {}
        self._lock = threading.Lock()

    @staticmethod
    def sector_supported(sector: str) -> bool:
        return sector in SUPPORTED_SECTORS

    def provision(self, range_id: str, sector: str):
        """Start (or return) the PLC for a range. Returns the endpoint, or None
        when the tier is off or the sector is not supported yet."""
        if not self.enabled or not self.sector_supported(sector):
            return None
        with self._lock:
            plc = self._plcs.get(range_id)
            if plc is None:
                plc = VirtualPlc(sector, tick_s=self.tick_s)
                plc.start()
                self._plcs[range_id] = plc
            return plc.endpoint()

    def endpoint(self, range_id: str):
        with self._lock:
            plc = self._plcs.get(range_id)
            return plc.endpoint() if plc else None

    def snapshot(self, range_id: str):
        with self._lock:
            plc = self._plcs.get(range_id)
        return plc.snapshot() if plc else None

    def reset(self, range_id: str):
        with self._lock:
            plc = self._plcs.get(range_id)
        if plc:
            plc.reset()

    def teardown(self, range_id: str):
        with self._lock:
            plc = self._plcs.pop(range_id, None)
        if plc:
            plc.stop()

    def teardown_all(self):
        with self._lock:
            plcs = list(self._plcs.values())
            self._plcs.clear()
        for plc in plcs:
            plc.stop()
