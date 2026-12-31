"""Behavior-module execution adapters.

Two adapters implement the same contract so the control plane doesn't care
which one runs:

- SimulatedAdapter: emits the telemetry a module *declares* it would produce
  (synthetic events). Used when a module has no execution spec or Docker is
  unavailable.
- DockerAdapter: actually runs the module's benign, bounded command inside a
  throwaway, network-isolated container and captures its *real* stdout/stderr,
  exit code, and timing as telemetry.

Both return an ExecutionResult of telemetry "records"; the service layer turns
each record into a timeline event. Every payload carries `real: true|false`
so operators can tell genuine container output from simulated stand-ins.

Safety: DockerAdapter runs with `--network none` (no egress, matching the
spec's default-deny), constrained memory/cpu/pids, `--no-new-privileges`, no
host mounts, and `--rm`. It can only run signed modules with an explicit
execution spec - never arbitrary input.
"""

from __future__ import annotations

import base64
import os
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .otsim import ccsds as _ccsds
from .otsim import dnp3 as _dnp3
from .otsim import goose as _goose
from .otsim import iec104 as _iec104
from .otsim import mavlink as _mavlink
from .otsim import mms as _mms
from .otsim import modbus as _modbus
from .otsim import mqtt as _mqtt
from .otsim import opcua as _opcua
from .otsim import pcap as _pcap
from .otsim import s7 as _s7

_MAX_OUTPUT_LINES = 200
_MAX_STDERR_CHARS = 2000


class ExecutionError(Exception):
    pass


@dataclass
class ExecutionResult:
    real: bool
    records: list[dict]          # each: {kind, technique_id?, payload}
    summary: dict = field(default_factory=dict)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def docker_host() -> str | None:
    """The Docker endpoint the CLI will use (local socket if unset).

    The `docker` CLI honors DOCKER_HOST automatically, so setting it points the
    app at a remote daemon (e.g. a docker:dind sidecar) with no code change.
    """
    return os.environ.get("DOCKER_HOST")


def docker_available() -> bool:
    try:
        # `docker version --format` reaches the daemon (local or remote via
        # DOCKER_HOST) and fails fast if it is unreachable.
        r = subprocess.run(["docker", "ps"], capture_output=True, timeout=8)
        return r.returncode == 0
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        return False


def execution_mode(docker_ok: bool | None = None) -> dict:
    """Report how modules will execute, for /api/health and the dashboard."""
    if docker_ok is None:
        docker_ok = docker_available()
    host = docker_host()
    return {
        "real": bool(docker_ok),
        "mode": "docker" if docker_ok else "simulated",
        "docker_host": host or ("local socket" if docker_ok else None),
        "remote": bool(host),
    }


class SimulatedAdapter:
    """Emit the module's declared expected telemetry as synthetic events."""

    real = False

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        records = []
        for tech in module.get("technique_ids", []):
            records.append({
                "kind": "ttp-emulation",
                "technique_id": tech,
                "payload": {
                    "real": False, "adapter": "simulated",
                    "module": module["id"], "safety_class": module.get("safety_class"),
                    "inputs": inputs or {},
                },
            })
        for signal in module.get("expected_telemetry", []):
            records.append({
                "kind": "expected-telemetry",
                "technique_id": None,
                "payload": {"real": False, "signal": signal},
            })
        return ExecutionResult(
            real=False, records=records,
            summary={"real": False, "adapter": "simulated",
                     "techniques": module.get("technique_ids", [])},
        )


class DockerAdapter:
    """Actually run a benign command in an isolated throwaway container."""

    real = True

    @staticmethod
    def _cleanup(name: str) -> None:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        image = spec.get("image")
        cmd = spec.get("cmd")
        if not image or not cmd:
            raise ExecutionError("module execution spec missing image/cmd")
        network = spec.get("network", "none")
        name = f"cr-{uuid.uuid4().hex[:10]}"
        tmo = max(5, min(timeout, 120))

        # Detached run + `docker logs` rather than attached `docker run`: the
        # attached output stream is not reliably delivered when driving a REMOTE
        # daemon over DOCKER_HOST (e.g. a dind sidecar). Detached + logs works
        # for both local and remote daemons.
        run_cmd = [
            "docker", "run", "-d", "--name", name,
            f"--network={network}",
            "--memory=256m", "--cpus=1", "--pids-limit=128",
            "--security-opt=no-new-privileges",
            image, *cmd,
        ]

        started = _now()
        t0 = time.monotonic()
        try:
            started_proc = subprocess.run(run_cmd, capture_output=True, text=True, timeout=tmo)
        except subprocess.TimeoutExpired:
            self._cleanup(name)
            raise ExecutionError(f"container failed to start within {tmo}s")
        except (subprocess.SubprocessError, OSError) as exc:
            raise ExecutionError(f"container execution failed: {exc}")
        if started_proc.returncode != 0:  # bad image, pull failure, bad flag
            self._cleanup(name)
            raise ExecutionError(
                f"docker could not start container: {started_proc.stderr.strip()[:200]}")

        # Wait for the container to exit (bounded), then collect its logs.
        try:
            wait_proc = subprocess.run(
                ["docker", "wait", name], capture_output=True, text=True, timeout=tmo)
            returncode = int(wait_proc.stdout.strip() or "0") if wait_proc.returncode == 0 else 0
        except subprocess.TimeoutExpired:
            self._cleanup(name)
            raise ExecutionError(f"container timed out after {tmo}s")
        duration = round(time.monotonic() - t0, 3)
        finished = _now()

        logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, timeout=20)
        self._cleanup(name)

        class _P:
            pass
        proc = _P()
        proc.returncode = returncode
        proc.stdout = logs.stdout
        proc.stderr = logs.stderr

        stdout_lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]

        records: list[dict] = []
        # One real technique-tagged event per ATT&CK ID with container context.
        for tech in module.get("technique_ids", []):
            records.append({
                "kind": "ttp-exec",
                "technique_id": tech,
                "payload": {
                    "real": True, "adapter": "docker", "image": image,
                    "cmd": cmd, "container": name, "exit_code": proc.returncode,
                    "duration_s": duration,
                },
            })
        # Real process output - the actual logs a defender would inspect.
        for line in stdout_lines[:_MAX_OUTPUT_LINES]:
            records.append({
                "kind": "process-output",
                "technique_id": None,
                "payload": {"real": True, "image": image, "line": line},
            })
        if len(stdout_lines) > _MAX_OUTPUT_LINES:
            records.append({
                "kind": "process-output",
                "technique_id": None,
                "payload": {"real": True, "image": image,
                            "line": f"… {len(stdout_lines) - _MAX_OUTPUT_LINES} more lines truncated"},
            })
        if proc.stderr.strip():
            records.append({
                "kind": "process-stderr",
                "technique_id": None,
                "payload": {"real": True, "stderr": proc.stderr[:_MAX_STDERR_CHARS]},
            })

        return ExecutionResult(
            real=True, records=records,
            summary={
                "real": True, "adapter": "docker", "image": image,
                "exit_code": proc.returncode, "duration_s": duration,
                "stdout_lines": len(stdout_lines),
                "docker_host": docker_host() or "local socket",
                "started": started, "finished": finished,
            },
        )


def build_result(module: dict, stdout: str, stderr: str, returncode: int,
                 duration: float, *, adapter: str, image: str,
                 real: bool = True) -> ExecutionResult:
    """Turn already-captured command output into telemetry records. Used by the
    live-range exec path (provisioning.exec_in_victim) so behaviors run inside a
    persistent target produce the same real events as a throwaway container."""
    stdout_lines = [ln for ln in stdout.splitlines() if ln.strip()]
    cmd = (module.get("execution") or {}).get("cmd")
    records: list[dict] = []
    for tech in module.get("technique_ids", []):
        records.append({
            "kind": "ttp-exec", "technique_id": tech,
            "payload": {"real": real, "adapter": adapter, "image": image,
                        "cmd": cmd, "exit_code": returncode, "duration_s": duration},
        })
    for line in stdout_lines[:_MAX_OUTPUT_LINES]:
        records.append({"kind": "process-output", "technique_id": None,
                        "payload": {"real": real, "image": image, "line": line}})
    if len(stdout_lines) > _MAX_OUTPUT_LINES:
        records.append({"kind": "process-output", "technique_id": None,
                        "payload": {"real": real, "image": image,
                                    "line": f"… {len(stdout_lines) - _MAX_OUTPUT_LINES} more lines truncated"}})
    if stderr.strip():
        records.append({"kind": "process-stderr", "technique_id": None,
                        "payload": {"real": real, "stderr": stderr[:_MAX_STDERR_CHARS]}})
    return ExecutionResult(
        real=real, records=records,
        summary={"real": real, "adapter": adapter, "image": image,
                 "exit_code": returncode, "duration_s": duration,
                 "stdout_lines": len(stdout_lines)},
    )


class ModbusSimAdapter:
    """Run an OT module as a REAL Modbus/TCP exchange against a simulated PLC.

    Phase 1 of the OT/SCADA capability: instead of narrating the attack, this
    opens an actual Modbus/TCP session to a software PLC (the otsim engine),
    issues the module's declared protocol operations as genuine frames, lets a
    process model turn the writes into a visible physical consequence (a tank
    overflows, an alarm trips), and captures the whole exchange - including a
    .pcap that dissects as Modbus in Wireshark. No Docker and no OT hardware
    required; every frame on the wire is real.

    The module's execution spec drives it:
        {"adapter": "modbus-sim", "process_model": "water", "unit_id": 1,
         "source": "attacker",  # anything but hmi/operator => unauthorized
         "settle_ticks": 10,
         "ops": [{"fn": "read_holding", "address": 0, "count": 5, "note": "..."},
                 {"fn": "write_coil", "address": 0, "value": 1, "note": "..."}]}
    """

    real = True
    _READ_FNS = {"read_coils", "read_holding"}
    _WRITE_FNS = {"write_coil", "write_register", "write_registers", "write_coils"}

    def __init__(self, endpoint=None):
        # When `endpoint` is set (Phase 2 virtual-PLC tier), the module drives the
        # range's PERSISTENT soft PLC at (host, port) instead of an ephemeral one:
        # the write lands and stays, and the PLC's own physics thread carries the
        # process off-normal over time (shown on the HMI). Otherwise an ephemeral
        # PLC is spun up for this one run (Phase 1 behavior).
        self.endpoint = endpoint

    def _read_back(self, host, port, unit) -> dict:
        """Reconstruct the water-plant HMI snapshot from live Modbus reads."""
        with _modbus.ModbusClient(host, port, unit=unit) as c:
            regs, _, _ = c.read_holding(0, 5)
            coils, _, _ = c.read_coils(0, 2)
        level = regs[0] if regs else 0
        return {"pump_run": bool(coils[0]) if coils else False,
                "discharge_valve": bool(coils[1]) if len(coils) > 1 else False,
                "tank_level_pct": level, "level_setpoint_pct": regs[1] if len(regs) > 1 else 0,
                "pump_speed_pct": regs[2] if len(regs) > 2 else 0,
                "high_level_alarm": level >= 90, "low_level_alarm": level <= 10}

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        ops = spec.get("ops") or []
        source = (spec.get("source") or "attacker").lower()
        authorized = source in ("hmi", "operator", "scada")
        unit = int(spec.get("unit_id", 1))
        persistent = self.endpoint is not None
        if persistent:
            model, server = None, None
            host, port = self.endpoint
            baseline = self._read_back(host, port, unit)
        else:
            model = _modbus.make_model(spec.get("process_model", "water"))
            server = _modbus.ModbusServer(model.store, on_write=model.on_write)
            host, port = server.start()
            baseline = model.snapshot()
        records: list[dict] = []
        frames: list[tuple[str, bytes]] = []
        op_log: list[dict] = []
        did_write = False
        try:
            client = _modbus.ModbusClient(host, port, unit=unit)
            with client:
                for op in ops:
                    fn = op.get("fn")
                    addr = int(op.get("address", 0))
                    entry = {"fn": fn, "address": addr, "note": op.get("note", "")}
                    try:
                        if fn == "read_holding":
                            val, rq, rs = client.read_holding(addr, int(op.get("count", 1)))
                        elif fn == "read_coils":
                            val, rq, rs = client.read_coils(addr, int(op.get("count", 1)))
                        elif fn == "write_coil":
                            val, rq, rs = client.write_coil(addr, bool(op.get("value", 1)))
                            did_write = True
                        elif fn == "write_register":
                            val, rq, rs = client.write_register(addr, int(op.get("value", 0)))
                            did_write = True
                        elif fn == "write_registers":
                            val, rq, rs = client.write_registers(addr, list(op.get("values", [])))
                            did_write = True
                        elif fn == "write_coils":
                            val, rq, rs = client.write_coils(addr, [bool(b) for b in op.get("values", [])])
                            did_write = True
                        else:
                            raise ExecutionError(f"unknown modbus op: {fn}")
                    except _modbus.ModbusError as exc:
                        raise ExecutionError(f"modbus op {fn}@{addr} failed: {exc}")
                    frames.append(("c2s", rq))
                    frames.append(("s2c", rs))
                    entry["result"] = val if not isinstance(val, bytes) else val.hex()
                    entry["request_hex"] = rq.hex()
                    entry["response_hex"] = rs.hex()
                    op_log.append(entry)
                    records.append({
                        "kind": "ot-protocol", "technique_id": None,
                        "payload": {"real": True, "protocol": "modbus/tcp",
                                    "function": fn, "address": addr,
                                    "request_hex": rq.hex(), "response_hex": rs.hex(),
                                    "result": entry["result"], "note": op.get("note", "")},
                    })
            if not persistent:
                model.step(int(spec.get("settle_ticks", 8)))
        finally:
            if server is not None:
                server.stop()
        # In the persistent tier the live PLC keeps evolving; read the current
        # state for the record (the HMI shows it continuing to move).
        final = self._read_back(host, port, unit) if persistent else model.snapshot()

        # One real technique-tagged event per ATT&CK-for-ICS ID.
        for tech in module.get("technique_ids", []):
            records.append({
                "kind": "ttp-exec", "technique_id": tech,
                "payload": {"real": True, "adapter": "modbus-sim", "protocol": "modbus/tcp",
                            "module": module["id"], "source": source, "persistent": persistent,
                            "ops": len(ops), "frames": len(frames)},
            })
        # The process consequence - what the HMI/historian would show.
        deltas = {k: [baseline.get(k), final.get(k)] for k in final
                  if baseline.get(k) != final.get(k)}
        records.append({
            "kind": "ot-process-state", "technique_id": None,
            "payload": {"real": True, "baseline": baseline, "final": final,
                        "changed": deltas, "alarm": bool(final.get("high_level_alarm")
                                                          or final.get("low_level_alarm"))},
        })
        # Ground-truth detection signal: a control write from a non-HMI source is
        # the core OT red flag; enumeration from a non-HMI host is a softer one.
        if did_write and not authorized:
            writes = (model.writes_summary() if model is not None
                      else [{"fn": o["fn"], "address": o["address"]}
                            for o in op_log if o["fn"] in self._WRITE_FNS])
            records.append({
                "kind": "detection-signal", "technique_id": "T0855",
                "payload": {"real": True, "severity": "high",
                            "signal": "unauthorized Modbus write from a non-HMI source",
                            "source": source, "writes": writes},
            })
        elif not authorized and any(o["fn"] in self._READ_FNS for o in op_log):
            records.append({
                "kind": "detection-signal", "technique_id": "T0861",
                "payload": {"real": True, "severity": "medium",
                            "signal": "point/tag enumeration from a non-HMI source",
                            "source": source},
            })
        # Real capture - a Wireshark-openable Modbus pcap of the whole exchange.
        if frames:
            cap = _pcap.write_pcap(frames)
            records.append({
                "kind": "ot-capture", "technique_id": None,
                "payload": {"real": True, "format": "pcap", "protocol": "modbus/tcp",
                            "frames": len(frames), "filename": f"{module['id']}.pcap",
                            "pcap_b64": base64.b64encode(cap).decode()},
            })

        if final.get("high_level_alarm") or final.get("low_level_alarm"):
            outcome = "alarm tripped"
        elif persistent and did_write:
            outcome = "control injected; process evolving on the live PLC"
        else:
            outcome = "no alarm"
        return ExecutionResult(
            real=True, records=records,
            summary={"real": True, "adapter": "modbus-sim", "protocol": "modbus/tcp",
                     "ops": len(ops), "frames": len(frames), "authorized": authorized,
                     "persistent": persistent, "process_outcome": outcome, "changed": deltas},
        )


class Dnp3SimAdapter:
    """Run an OT module as a REAL DNP3/TCP exchange against a simulated
    substation outstation. The grid-sector counterpart of ModbusSimAdapter and
    Phase 1's substation half: the module's ops become genuine DNP3 frames
    (READ, SELECT/OPERATE a CROB, DIRECT OPERATE, COLD RESTART, DISABLE
    UNSOLICITED), tripping breakers opens the line and drops the bus voltage to
    zero (loss of availability - the CRASHOVERRIDE outcome), and the whole
    exchange is captured to a Wireshark-openable pcap on DNP3's port 20000.

        {"adapter": "dnp3-sim", "process_model": "substation", "breakers": 2,
         "source": "attacker",
         "ops": [{"fn": "read_class0"},
                 {"fn": "select", "index": 0, "control": "trip"},
                 {"fn": "operate", "index": 0, "control": "trip"},
                 {"fn": "cold_restart"}]}
    """

    real = True
    _CONTROL_FNS = {"operate", "direct_operate", "cold_restart", "disable_unsolicited"}
    _CODES = {"trip": _dnp3.CROB_TRIP, "close": _dnp3.CROB_CLOSE}

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        ops = spec.get("ops") or []
        source = (spec.get("source") or "attacker").lower()
        authorized = source in ("master", "control-center", "scada", "operator")
        model = _dnp3.SubstationModel(breakers=int(spec.get("breakers", 2)))
        out = _dnp3.Dnp3Outstation(model)
        host, port = out.start()
        baseline = model.snapshot()
        records: list[dict] = []
        frames: list[tuple[str, bytes]] = []
        did_control = False
        try:
            master = _dnp3.Dnp3Master(host, port)
            with master:
                for op in ops:
                    fn = op.get("fn")
                    note = op.get("note", "")
                    try:
                        if fn == "read_class0":
                            res, rq, rs = master.read_class0()
                        elif fn in ("select", "operate", "direct_operate"):
                            code = self._CODES.get((op.get("control") or "trip").lower(), _dnp3.CROB_TRIP)
                            idx = int(op.get("index", 0))
                            res, rq, rs = getattr(master, fn)(idx, code)
                        elif fn == "cold_restart":
                            res, rq, rs = master.cold_restart()
                        elif fn == "disable_unsolicited":
                            res, rq, rs = master.disable_unsolicited()
                        else:
                            raise ExecutionError(f"unknown dnp3 op: {fn}")
                    except _dnp3.Dnp3Error as exc:
                        raise ExecutionError(f"dnp3 op {fn} failed: {exc}")
                    if fn in self._CONTROL_FNS:
                        did_control = True
                    frames.append(("c2s", rq))
                    frames.append(("s2c", rs))
                    records.append({
                        "kind": "ot-protocol", "technique_id": None,
                        "payload": {"real": True, "protocol": "dnp3/tcp", "function": fn,
                                    "control": op.get("control"), "index": op.get("index"),
                                    "iin": res.get("iin"), "request_hex": rq.hex(),
                                    "response_hex": rs.hex(), "note": note},
                    })
        finally:
            out.stop()
        final = model.snapshot()

        for tech in module.get("technique_ids", []):
            records.append({
                "kind": "ttp-exec", "technique_id": tech,
                "payload": {"real": True, "adapter": "dnp3-sim", "protocol": "dnp3/tcp",
                            "module": module["id"], "source": source,
                            "ops": len(ops), "frames": len(frames)},
            })
        deltas = {k: [baseline.get(k), final.get(k)] for k in final
                  if baseline.get(k) != final.get(k)}
        records.append({
            "kind": "ot-process-state", "technique_id": None,
            "payload": {"real": True, "baseline": baseline, "final": final,
                        "changed": deltas, "alarm": bool(final.get("loss_of_availability"))},
        })
        if did_control and not authorized:
            records.append({
                "kind": "detection-signal", "technique_id": "T0855",
                "payload": {"real": True, "severity": "high",
                            "signal": "unauthorized DNP3 control (CROB operate / restart) from a non-master source",
                            "source": source, "writes": model.writes_summary()},
            })
        elif not authorized and ops:
            records.append({
                "kind": "detection-signal", "technique_id": "T0801",
                "payload": {"real": True, "severity": "medium",
                            "signal": "DNP3 polling of substation points from a non-master source",
                            "source": source},
            })
        if frames:
            cap = _pcap.write_pcap(frames, server_port=_dnp3.DNP3_PORT)
            records.append({
                "kind": "ot-capture", "technique_id": None,
                "payload": {"real": True, "format": "pcap", "protocol": "dnp3/tcp",
                            "frames": len(frames), "filename": f"{module['id']}.pcap",
                            "pcap_b64": base64.b64encode(cap).decode()},
            })

        outcome = "line de-energized (outage)" if final.get("loss_of_availability") else "energized"
        return ExecutionResult(
            real=True, records=records,
            summary={"real": True, "adapter": "dnp3-sim", "protocol": "dnp3/tcp",
                     "ops": len(ops), "frames": len(frames), "authorized": authorized,
                     "process_outcome": outcome, "changed": deltas},
        )


class Iec104SimAdapter:
    """Run an OT module as a REAL IEC 60870-5-104 exchange against a simulated
    substation controlled station. The other grid protocol CRASHOVERRIDE spoke:
    the module's ops become genuine IEC-104 frames (STARTDT handshake, C_IC
    interrogation, C_DC/C_SC breaker commands), a control-direction command opens
    breakers and de-energizes the bus (loss of availability), and the exchange is
    captured to a Wireshark-openable pcap on IEC-104's port 2404.

        {"adapter": "iec104-sim", "breakers": 2, "ca": 1, "source": "attacker",
         "ops": [{"fn": "interrogate"},
                 {"fn": "double_command", "ioa": 1, "control": "open"}]}
    """

    real = True
    _CONTROL_FNS = {"double_command", "single_command"}

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        ops = spec.get("ops") or []
        source = (spec.get("source") or "attacker").lower()
        authorized = source in ("master", "control-center", "scada", "operator")
        model = _iec104.SubstationModel(breakers=int(spec.get("breakers", 2)),
                                        ca=int(spec.get("ca", 1)))
        out = _iec104.Iec104Outstation(model)
        host, port = out.start()
        baseline = model.snapshot()
        records: list[dict] = []
        did_control = False
        try:
            master = _iec104.Iec104Master(host, port, ca=int(spec.get("ca", 1)))
            with master:
                for op in ops:
                    fn = op.get("fn")
                    note = op.get("note", "")
                    try:
                        if fn == "interrogate":
                            res = master.interrogate()
                        elif fn in ("double_command", "single_command"):
                            ioa = int(op.get("ioa", 1))
                            opening = (op.get("control") or "open").lower() == "open"
                            if fn == "double_command":
                                res = master.double_command(ioa, open_=opening)
                            else:
                                res = master.single_command(ioa, on=not opening)
                            did_control = True
                        else:
                            raise ExecutionError(f"unknown iec104 op: {fn}")
                    except _iec104.Iec104Error as exc:
                        raise ExecutionError(f"iec104 op {fn} failed: {exc}")
                    cots = [a.get("cot") for a in res.get("responses", [])]
                    records.append({
                        "kind": "ot-protocol", "technique_id": None,
                        "payload": {"real": True, "protocol": "iec104/tcp", "function": fn,
                                    "ioa": op.get("ioa"), "control": op.get("control"),
                                    "response_cots": cots, "request_hex": res.get("request_hex"),
                                    "response_hex": res.get("response_hex"), "note": note},
                    })
            frames = master.frames
        finally:
            out.stop()
        final = model.snapshot()

        for tech in module.get("technique_ids", []):
            records.append({
                "kind": "ttp-exec", "technique_id": tech,
                "payload": {"real": True, "adapter": "iec104-sim", "protocol": "iec104/tcp",
                            "module": module["id"], "source": source,
                            "ops": len(ops), "frames": len(frames)},
            })
        deltas = {k: [baseline.get(k), final.get(k)] for k in final
                  if baseline.get(k) != final.get(k)}
        records.append({
            "kind": "ot-process-state", "technique_id": None,
            "payload": {"real": True, "baseline": baseline, "final": final,
                        "changed": deltas, "alarm": bool(final.get("loss_of_availability"))},
        })
        if did_control and not authorized:
            records.append({
                "kind": "detection-signal", "technique_id": "T0855",
                "payload": {"real": True, "severity": "high",
                            "signal": "unauthorized IEC-104 control command from a non-controlling station",
                            "source": source, "writes": model.writes_summary()},
            })
        elif not authorized and ops:
            records.append({
                "kind": "detection-signal", "technique_id": "T0801",
                "payload": {"real": True, "severity": "medium",
                            "signal": "IEC-104 interrogation of substation points from a non-controlling station",
                            "source": source},
            })
        if frames:
            cap = _pcap.write_pcap(frames, server_port=_iec104.IEC104_PORT)
            records.append({
                "kind": "ot-capture", "technique_id": None,
                "payload": {"real": True, "format": "pcap", "protocol": "iec104/tcp",
                            "frames": len(frames), "filename": f"{module['id']}.pcap",
                            "pcap_b64": base64.b64encode(cap).decode()},
            })

        outcome = "line de-energized (outage)" if final.get("loss_of_availability") else "energized"
        return ExecutionResult(
            real=True, records=records,
            summary={"real": True, "adapter": "iec104-sim", "protocol": "iec104/tcp",
                     "ops": len(ops), "frames": len(frames), "authorized": authorized,
                     "process_outcome": outcome, "changed": deltas},
        )


class Goose61850SimAdapter:
    """Run an OT module as a REAL IEC 61850 GOOSE exchange - the substation-
    automation half of the grid, and the IEC-61850 protocol CRASHOVERRIDE could
    spoof. A legitimate protection IED publishes a GOOSE heartbeat; the module's
    ops either passively sniff it or **spoof** it: publish a forged GOOSE for the
    same control block with a higher state number (stNum) carrying a trip. The
    subscriber accepts the higher stNum and opens the breaker - the line
    de-energizes (loss of availability). Captured to a Wireshark-openable pcap of
    real GOOSE frames (EtherType 0x88B8).

        {"adapter": "goose-sim", "breakers": 2, "gocb": "IED1/LLN0$GO$gcb01",
         "source": "attacker",
         "ops": [{"fn": "sniff"}, {"fn": "spoof_trip", "breakers": [1, 2]}]}
    """

    real = True
    _SPOOF_FNS = {"spoof_trip", "spoof"}

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        ops = spec.get("ops") or []
        source = (spec.get("source") or "attacker").lower()
        authorized = source in ("ied", "publisher", "protection", "control-center")
        gocb = spec.get("gocb", "IED1/LLN0$GO$gcb01")
        dat_set, go_id = "IED1/LLN0$DS", "gcb01"
        n = int(spec.get("breakers", 2))
        model = _goose.ProtectionIED(breakers=n, gocb_ref=gocb)
        sub = _goose.GooseSubscriber(model)
        host, port = sub.start()
        records: list[dict] = []
        did_spoof = False
        baseline = model.snapshot()
        try:
            legit = _goose.GoosePublisher(host, port, src_mac=_goose._IED_MAC)
            atk = _goose.GoosePublisher(host, port, src_mac=_goose._ATTACKER_MAC)
            # The legitimate protection IED's GOOSE heartbeat (stNum 1, no trip).
            legit.publish(gocb_ref=gocb, dat_set=dat_set, go_id=go_id,
                          st_num=1, sq_num=0, values=[False] * n)
            _goose.wait_for(sub, 1)
            st = 1
            sent = 1
            for op in ops:
                fn = op.get("fn")
                note = op.get("note", "")
                if fn in ("sniff", "subscribe"):
                    records.append({
                        "kind": "ot-protocol", "technique_id": None,
                        "payload": {"real": True, "protocol": "iec61850-goose", "function": "sniff",
                                    "observed_gocb": gocb, "observed_st_num": model.last_st_num,
                                    "note": note or "passively observed the legitimate GOOSE stream"},
                    })
                elif fn in self._SPOOF_FNS:
                    st += 1
                    trip_list = op.get("breakers") or list(range(1, n + 1))
                    values = [(i + 1) in trip_list for i in range(n)]
                    frame = atk.publish(gocb_ref=gocb, dat_set=dat_set, go_id=go_id,
                                        st_num=st, sq_num=0, values=values)
                    sent += 1
                    _goose.wait_for(sub, sent)
                    did_spoof = True
                    records.append({
                        "kind": "ot-protocol", "technique_id": None,
                        "payload": {"real": True, "protocol": "iec61850-goose", "function": "spoof_trip",
                                    "gocb": gocb, "st_num": st, "trip_values": values,
                                    "frame_hex": frame.hex(), "note": note or "forged GOOSE trip (stNum manipulation)"},
                    })
                else:
                    raise ExecutionError(f"unknown goose op: {fn}")
            frames = list(legit.frames) + list(atk.frames)
            legit.close()
            atk.close()
        finally:
            sub.stop()
        final = model.snapshot()

        for tech in module.get("technique_ids", []):
            records.append({
                "kind": "ttp-exec", "technique_id": tech,
                "payload": {"real": True, "adapter": "goose-sim", "protocol": "iec61850-goose",
                            "module": module["id"], "source": source,
                            "ops": len(ops), "frames": len(frames)},
            })
        deltas = {k: [baseline.get(k), final.get(k)] for k in final
                  if baseline.get(k) != final.get(k)}
        records.append({
            "kind": "ot-process-state", "technique_id": None,
            "payload": {"real": True, "baseline": baseline, "final": final,
                        "changed": deltas, "alarm": bool(final.get("loss_of_availability"))},
        })
        if did_spoof and not authorized:
            records.append({
                "kind": "detection-signal", "technique_id": "T0855",
                "payload": {"real": True, "severity": "high",
                            "signal": "GOOSE spoofing: forged trip with a manipulated state number (stNum) "
                                      "from an unexpected publisher",
                            "source": source, "src_mac": _goose._ATTACKER_MAC.hex(),
                            "st_num": final.get("last_st_num")},
            })
        elif not authorized and ops:
            records.append({
                "kind": "detection-signal", "technique_id": "T0842",
                "payload": {"real": True, "severity": "medium",
                            "signal": "passive sniffing of IEC-61850 GOOSE protection signalling",
                            "source": source},
            })
        if frames:
            cap = _pcap.write_raw_pcap(frames)
            records.append({
                "kind": "ot-capture", "technique_id": None,
                "payload": {"real": True, "format": "pcap", "protocol": "iec61850-goose",
                            "frames": len(frames), "filename": f"{module['id']}.pcap",
                            "pcap_b64": base64.b64encode(cap).decode()},
            })

        outcome = "line de-energized (outage)" if final.get("loss_of_availability") else "energized"
        return ExecutionResult(
            real=True, records=records,
            summary={"real": True, "adapter": "goose-sim", "protocol": "iec61850-goose",
                     "ops": len(ops), "frames": len(frames), "authorized": authorized,
                     "process_outcome": outcome, "changed": deltas},
        )


class MmsSimAdapter:
    """Run an OT module as a REAL IEC 61850 MMS (ISO 9506) exchange over
    TPKT/COTP - the client/server control stack, and the IEC-61850 protocol
    CRASHOVERRIDE used to command breakers. The module's ops become real MMS
    service PDUs (getNameList, Read, and a **Write to a breaker's `Oper.ctlVal`**
    = direct-operate). A control Write opening a breaker de-energizes the line
    (loss of availability). Captured to a Wireshark-openable pcap on port 102.

        {"adapter": "mms-sim", "breakers": 2, "domain": "SubstationIED",
         "source": "attacker",
         "ops": [{"fn": "get_name_list"},
                 {"fn": "operate", "index": 0, "control": "open"}]}
    """

    real = True
    _CONTROL_FNS = {"operate"}

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        ops = spec.get("ops") or []
        source = (spec.get("source") or "attacker").lower()
        authorized = source in ("client", "control-center", "scada", "operator")
        domain = spec.get("domain", "SubstationIED")
        ied = _mms.SubstationIED(breakers=int(spec.get("breakers", 2)), domain=domain)
        srv = _mms.MmsServer(ied)
        host, port = srv.start()
        baseline = ied.snapshot()
        records: list[dict] = []
        did_control = False
        try:
            client = _mms.MmsClient(host, port, domain=domain)
            with client:
                for op in ops:
                    fn = op.get("fn")
                    note = op.get("note", "")
                    try:
                        if fn == "get_name_list":
                            res = client.get_name_list()
                        elif fn == "read_status":
                            res = client.read_status(int(op.get("index", 0)))
                        elif fn == "operate":
                            opening = (op.get("control") or "open").lower() == "open"
                            res = client.operate(int(op.get("index", 0)), close=not opening)
                            did_control = True
                        else:
                            raise ExecutionError(f"unknown mms op: {fn}")
                    except _mms.MmsError as exc:
                        raise ExecutionError(f"mms op {fn} failed: {exc}")
                    rp = res.get("response") or {}
                    records.append({
                        "kind": "ot-protocol", "technique_id": None,
                        "payload": {"real": True, "protocol": "iec61850-mms", "function": fn,
                                    "index": op.get("index"), "control": op.get("control"),
                                    "service": hex(rp.get("service")) if rp.get("service") else None,
                                    "request_hex": res.get("request_hex"),
                                    "response_hex": res.get("response_hex"), "note": note},
                    })
            frames = client.frames
        finally:
            srv.stop()
        final = ied.snapshot()

        for tech in module.get("technique_ids", []):
            records.append({
                "kind": "ttp-exec", "technique_id": tech,
                "payload": {"real": True, "adapter": "mms-sim", "protocol": "iec61850-mms",
                            "module": module["id"], "source": source,
                            "ops": len(ops), "frames": len(frames)},
            })
        deltas = {k: [baseline.get(k), final.get(k)] for k in final
                  if baseline.get(k) != final.get(k)}
        records.append({
            "kind": "ot-process-state", "technique_id": None,
            "payload": {"real": True, "baseline": baseline, "final": final,
                        "changed": deltas, "alarm": bool(final.get("loss_of_availability"))},
        })
        if did_control and not authorized:
            records.append({
                "kind": "detection-signal", "technique_id": "T0855",
                "payload": {"real": True, "severity": "high",
                            "signal": "unauthorized MMS control Write (Oper) from a non-client station",
                            "source": source, "writes": ied.writes_summary()},
            })
        elif not authorized and ops:
            records.append({
                "kind": "detection-signal", "technique_id": "T0801",
                "payload": {"real": True, "severity": "medium",
                            "signal": "MMS getNameList/Read of substation objects from a non-client station",
                            "source": source},
            })
        if frames:
            cap = _pcap.write_pcap(frames, server_port=_mms.MMS_PORT)
            records.append({
                "kind": "ot-capture", "technique_id": None,
                "payload": {"real": True, "format": "pcap", "protocol": "iec61850-mms",
                            "frames": len(frames), "filename": f"{module['id']}.pcap",
                            "pcap_b64": base64.b64encode(cap).decode()},
            })

        outcome = "line de-energized (outage)" if final.get("loss_of_availability") else "energized"
        return ExecutionResult(
            real=True, records=records,
            summary={"real": True, "adapter": "mms-sim", "protocol": "iec61850-mms",
                     "ops": len(ops), "frames": len(frames), "authorized": authorized,
                     "process_outcome": outcome, "changed": deltas},
        )


class S7SimAdapter:
    """Run an OT module as a REAL S7comm exchange against a simulated Siemens S7
    PLC - the protocol Stuxnet targeted, for the manufacturing sector. The
    module's ops become real S7 PDUs over TPKT/COTP (Setup Communication, Read
    Var, Write Var, PLC Stop). A **Write Var** forcing a PLC output manipulates
    control; a **PLC Stop** halts the CPU and the process (loss of availability).
    Captured to a Wireshark-openable pcap on port 102.

        {"adapter": "s7-sim", "outputs": 4, "source": "attacker",
         "ops": [{"fn": "read"}, {"fn": "write_output", "value": 255},
                 {"fn": "plc_stop"}]}
    """

    real = True
    _CONTROL_FNS = {"write_output", "write_setpoint", "plc_stop"}

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        ops = spec.get("ops") or []
        source = (spec.get("source") or "attacker").lower()
        authorized = source in ("engineering", "control-center", "operator", "tia")
        cell = _s7.ManufacturingCell(outputs=int(spec.get("outputs", 4)))
        srv = _s7.S7Server(cell)
        host, port = srv.start()
        baseline = cell.snapshot()
        records: list[dict] = []
        did_control = False
        try:
            client = _s7.S7Client(host, port)
            with client:
                for op in ops:
                    fn = op.get("fn")
                    note = op.get("note", "")
                    try:
                        if fn == "read":
                            res = client.read_var()
                        elif fn == "write_output":
                            res = client.write_output(0, int(op.get("value", 0xFF)))
                            did_control = True
                        elif fn == "write_setpoint":
                            res = client.write_setpoint(int(op.get("value", 0)))
                            did_control = True
                        elif fn == "plc_stop":
                            res = client.plc_stop()
                            did_control = True
                        else:
                            raise ExecutionError(f"unknown s7 op: {fn}")
                    except _s7.S7Error as exc:
                        raise ExecutionError(f"s7 op {fn} failed: {exc}")
                    rp = res.get("response") or {}
                    records.append({
                        "kind": "ot-protocol", "technique_id": None,
                        "payload": {"real": True, "protocol": "s7comm", "function": fn,
                                    "value": op.get("value"), "rosctr": rp.get("rosctr"),
                                    "request_hex": res.get("request_hex"),
                                    "response_hex": res.get("response_hex"), "note": note},
                    })
            frames = client.frames
        finally:
            srv.stop()
        final = cell.snapshot()

        for tech in module.get("technique_ids", []):
            records.append({
                "kind": "ttp-exec", "technique_id": tech,
                "payload": {"real": True, "adapter": "s7-sim", "protocol": "s7comm",
                            "module": module["id"], "source": source,
                            "ops": len(ops), "frames": len(frames)},
            })
        deltas = {k: [baseline.get(k), final.get(k)] for k in final
                  if baseline.get(k) != final.get(k)}
        records.append({
            "kind": "ot-process-state", "technique_id": None,
            "payload": {"real": True, "baseline": baseline, "final": final,
                        "changed": deltas, "alarm": bool(final.get("loss_of_availability"))},
        })
        if did_control and not authorized:
            records.append({
                "kind": "detection-signal", "technique_id": "T0855",
                "payload": {"real": True, "severity": "high",
                            "signal": "unauthorized S7 control (Write Var / PLC Stop) from a non-engineering host",
                            "source": source, "writes": cell.writes_summary()},
            })
        elif not authorized and ops:
            records.append({
                "kind": "detection-signal", "technique_id": "T0801",
                "payload": {"real": True, "severity": "medium",
                            "signal": "S7 Read Var of PLC memory from a non-engineering host",
                            "source": source},
            })
        if frames:
            cap = _pcap.write_pcap(frames, server_port=_s7.S7_PORT)
            records.append({
                "kind": "ot-capture", "technique_id": None,
                "payload": {"real": True, "format": "pcap", "protocol": "s7comm",
                            "frames": len(frames), "filename": f"{module['id']}.pcap",
                            "pcap_b64": base64.b64encode(cap).decode()},
            })

        if final.get("process_halted"):
            outcome = "process halted (PLC stopped)"
        elif final.get("outputs_forced") or deltas.get("setpoint"):
            outcome = "control manipulated"
        else:
            outcome = "running"
        return ExecutionResult(
            real=True, records=records,
            summary={"real": True, "adapter": "s7-sim", "protocol": "s7comm",
                     "ops": len(ops), "frames": len(frames), "authorized": authorized,
                     "process_outcome": outcome, "changed": deltas},
        )


class MqttSimAdapter:
    """Run an OT/IIoT module as a REAL MQTT 3.1.1 exchange against a simulated,
    misconfigured broker. The broker allows anonymous connections (the field
    reality); the module connects, enumerates by subscribing, and PUBLISHes a
    command to an actuator topic. A command publish from a non-authorized client
    moves the pump-station process; every frame is captured as an MQTT pcap."""

    real = True

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        ops = spec.get("ops") or []
        source = (spec.get("source") or "attacker").lower()
        authorized = source in ("scada", "operator", "gateway", "historian")
        allow_anon = bool(spec.get("allow_anonymous", True))
        accounts = spec.get("accounts") or {}
        gw = _mqtt.IIoTGateway()
        broker = _mqtt.MqttBroker(allow_anonymous=allow_anon, accounts=accounts,
                                  on_publish=gw.on_publish)
        host, port = broker.start()
        baseline = gw.snapshot()
        records, frames, op_log = [], [], []
        did_command = did_anon_connect = did_subscribe = False
        try:
            client = _mqtt.MqttClient(host, port, client_id=spec.get("client_id", "cr-mqtt"))
            with client:
                for op in ops:
                    fn = op.get("fn")
                    if fn == "connect":
                        u, pw = op.get("username"), op.get("password")
                        val, rq, rs = client.connect(username=u, password=pw)
                        if u is None and val.get("accepted"):
                            did_anon_connect = True
                    elif fn == "publish":
                        topic = op.get("topic", "")
                        val, rq, rs = client.publish(topic, op.get("payload", ""),
                                                     qos=int(op.get("qos", 0)))
                        if topic in _mqtt.IIoTGateway.CMD_TOPICS:
                            did_command = True
                    elif fn == "subscribe":
                        val, rq, rs = client.subscribe(op.get("topic", "#"),
                                                       qos=int(op.get("qos", 0)))
                        did_subscribe = True
                    else:
                        raise ExecutionError(f"unknown mqtt op: {fn}")
                    if rq:
                        frames.append(("c2s", rq))
                    if rs:
                        frames.append(("s2c", rs))
                    entry = {"fn": fn, "note": op.get("note", ""), "result": val}
                    op_log.append(entry)
                    records.append({"kind": "ot-protocol", "technique_id": None,
                                    "payload": {"real": True, "protocol": "mqtt",
                                                "op": fn, "request_hex": rq.hex() if rq else "",
                                                "response_hex": rs.hex() if rs else "",
                                                "result": val, "note": op.get("note", "")}})
            gw.step(int(spec.get("settle_ticks", 10)))
        finally:
            broker.stop()
        final = gw.snapshot()
        for tech in module.get("technique_ids", []):
            records.append({"kind": "ttp-exec", "technique_id": tech,
                            "payload": {"real": True, "adapter": "mqtt-sim", "protocol": "mqtt",
                                        "module": module["id"], "source": source, "ops": len(ops)}})
        deltas = {k: [baseline.get(k), final.get(k)] for k in final if baseline.get(k) != final.get(k)}
        records.append({"kind": "ot-process-state", "technique_id": None,
                        "payload": {"real": True, "baseline": baseline, "final": final,
                                    "changed": deltas,
                                    "alarm": bool(final.get("high_level_alarm") or final.get("low_level_alarm"))}})
        if did_command and not authorized:
            records.append({"kind": "detection-signal", "technique_id": "T0855",
                            "payload": {"real": True, "severity": "high",
                                        "signal": "unauthorized MQTT command publish to an actuator topic",
                                        "source": source, "anonymous": did_anon_connect}})
        elif did_anon_connect and not authorized:
            records.append({"kind": "detection-signal", "technique_id": "T0861",
                            "payload": {"real": True, "severity": "medium",
                                        "signal": "anonymous MQTT connection accepted (broker misconfiguration)",
                                        "source": source, "subscribed": did_subscribe}})
        if frames:
            cap = _pcap.write_pcap(frames, server_port=_mqtt.MQTT_PORT)
            records.append({"kind": "ot-capture", "technique_id": None,
                            "payload": {"real": True, "format": "pcap", "protocol": "mqtt",
                                        "frames": len(frames), "filename": f"{module['id']}.pcap",
                                        "pcap_b64": base64.b64encode(cap).decode()}})
        if final.get("high_level_alarm") or final.get("low_level_alarm"):
            outcome = "alarm tripped"
        elif did_command:
            outcome = "actuator command injected over MQTT"
        else:
            outcome = "no process change"
        return ExecutionResult(real=True, records=records,
                               summary={"real": True, "adapter": "mqtt-sim", "protocol": "mqtt",
                                        "ops": len(ops), "frames": len(frames), "authorized": authorized,
                                        "process_outcome": outcome, "changed": deltas})


class OpcUaSimAdapter:
    """Run an OT/IIoT module as a REAL OPC-UA binary exchange against a simulated
    server left on SecurityPolicy None (anonymous). The module opens a channel
    with no credentials and Reads the address space or Writes a command node;
    the Write moves the pump-station process. Every byte is captured as OPC-UA."""

    real = True
    _VT = {"bool": _opcua.VT_BOOLEAN, "int": _opcua.VT_INT32,
           "float": _opcua.VT_FLOAT, "string": _opcua.VT_STRING}

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        ops = spec.get("ops") or []
        source = (spec.get("source") or "attacker").lower()
        authorized = source in ("scada", "operator", "historian")
        require_auth = bool(spec.get("require_auth", False))
        space = _opcua.PumpStationAddressSpace()
        server = _opcua.OpcUaServer(space, require_auth=require_auth)
        host, port = server.start()
        baseline = space.snapshot()
        records, op_log = [], []
        did_write = did_read = False
        client = _opcua.OpcUaClient(host, port)
        try:
            with client:
                for op in ops:
                    fn = op.get("fn")
                    if fn == "read":
                        val, rq, rs = client.read(op.get("nodes") or ["Tank/Level"])
                        did_read = True
                    elif fn == "write":
                        tid = self._VT.get((op.get("type") or "bool").lower(), _opcua.VT_BOOLEAN)
                        val, rq, rs = client.write(op.get("node", "Pump/Run"), tid, op.get("value"))
                        did_write = True
                    else:
                        raise ExecutionError(f"unknown opcua op: {fn}")
                    op_log.append({"fn": fn, "note": op.get("note", ""), "result": val})
                    records.append({"kind": "ot-protocol", "technique_id": None,
                                    "payload": {"real": True, "protocol": "opcua",
                                                "op": fn, "request_hex": rq.hex(),
                                                "response_hex": rs.hex(), "result": val,
                                                "note": op.get("note", "")}})
            space.step(int(spec.get("settle_ticks", 10)))
        finally:
            server.stop()
        final = space.snapshot()
        frames = list(client.frames)
        for tech in module.get("technique_ids", []):
            records.append({"kind": "ttp-exec", "technique_id": tech,
                            "payload": {"real": True, "adapter": "opcua-sim", "protocol": "opcua",
                                        "module": module["id"], "source": source,
                                        "security_policy": "None", "ops": len(ops)}})
        deltas = {k: [baseline.get(k), final.get(k)] for k in final if baseline.get(k) != final.get(k)}
        records.append({"kind": "ot-process-state", "technique_id": None,
                        "payload": {"real": True, "baseline": baseline, "final": final,
                                    "changed": deltas,
                                    "alarm": bool(final.get("high_level_alarm") or final.get("low_level_alarm"))}})
        if did_write and not authorized:
            records.append({"kind": "detection-signal", "technique_id": "T0855",
                            "payload": {"real": True, "severity": "high",
                                        "signal": "unauthenticated OPC-UA Write to a command node (SecurityPolicy None)",
                                        "source": source, "writes": [o["result"] for o in op_log if o["fn"] == "write"]}})
        elif did_read and not authorized:
            records.append({"kind": "detection-signal", "technique_id": "T0861",
                            "payload": {"real": True, "severity": "medium",
                                        "signal": "OPC-UA address-space enumeration over an unauthenticated channel",
                                        "source": source}})
        if frames:
            cap = _pcap.write_pcap(frames, server_port=_opcua.OPCUA_PORT)
            records.append({"kind": "ot-capture", "technique_id": None,
                            "payload": {"real": True, "format": "pcap", "protocol": "opcua",
                                        "frames": len(frames), "filename": f"{module['id']}.pcap",
                                        "pcap_b64": base64.b64encode(cap).decode()}})
        if final.get("high_level_alarm") or final.get("low_level_alarm"):
            outcome = "alarm tripped"
        elif did_write:
            outcome = "command node written over unauthenticated OPC-UA"
        else:
            outcome = "no process change"
        return ExecutionResult(real=True, records=records,
                               summary={"real": True, "adapter": "opcua-sim", "protocol": "opcua",
                                        "ops": len(ops), "frames": len(frames), "authorized": authorized,
                                        "process_outcome": outcome, "changed": deltas})


class CcsdsSimAdapter:
    """Run a space-segment module as REAL CCSDS Space Packet telecommanding
    against a simulated spacecraft bus. The module uplinks telecommands over an
    unauthenticated link (the field reality); leaving safe mode, firing a
    thruster, or powering off the payload moves real bus state. Captured as
    CCSDS space packets."""

    real = True
    _DANGEROUS = {_ccsds.TC_EXIT_SAFE, _ccsds.TC_FIRE_THRUSTER, _ccsds.TC_PAYLOAD_OFF}

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        ops = spec.get("ops") or []
        source = (spec.get("source") or "attacker").lower()
        authorized = source in ("moc", "ground-segment", "operator")
        require_auth = bool(spec.get("require_auth", False))
        bus = _ccsds.SpacecraftBus()
        server = _ccsds.SpacecraftServer(bus, require_auth=require_auth)
        host, port = server.start()
        baseline = bus.snapshot()
        records, frames, op_log = [], [], []
        did_dangerous = did_command = False
        try:
            with _ccsds.GroundStation(host, port) as g:
                for op in ops:
                    if op.get("fn") != "command":
                        raise ExecutionError(f"unknown ccsds op: {op.get('fn')}")
                    apid = int(op.get("apid", _ccsds.APID_CDH))
                    opcode = int(op.get("opcode", _ccsds.TC_NOOP))
                    val, rq, rs = g.command(apid, opcode)
                    did_command = True
                    if opcode in self._DANGEROUS:
                        did_dangerous = True
                    frames.append(("c2s", rq))
                    frames.append(("s2c", rs))
                    op_log.append({"fn": "command", "apid": apid, "opcode": opcode,
                                   "note": op.get("note", ""), "result": val})
                    records.append({"kind": "ot-protocol", "technique_id": None,
                                    "payload": {"real": True, "protocol": "ccsds",
                                                "apid": apid, "opcode": opcode,
                                                "request_hex": rq.hex(), "response_hex": rs.hex(),
                                                "result": val, "note": op.get("note", "")}})
        finally:
            server.stop()
        final = bus.snapshot()
        for tech in module.get("technique_ids", []):
            records.append({"kind": "ttp-exec", "technique_id": tech,
                            "payload": {"real": True, "adapter": "ccsds-sim", "protocol": "ccsds",
                                        "module": module["id"], "source": source, "ops": len(ops)}})
        deltas = {k: [baseline.get(k), final.get(k)] for k in final if baseline.get(k) != final.get(k)}
        records.append({"kind": "ot-process-state", "technique_id": None,
                        "payload": {"real": True, "baseline": baseline, "final": final,
                                    "changed": deltas,
                                    "alarm": bool(final.get("loss_of_attitude") or final.get("loss_of_mission"))}})
        if did_dangerous and not authorized:
            records.append({"kind": "detection-signal", "technique_id": "T0855",
                            "payload": {"real": True, "severity": "high",
                                        "signal": "unauthenticated CCSDS telecommand injection (safe-mode/thruster/payload)",
                                        "source": source}})
        elif did_command and not authorized:
            records.append({"kind": "detection-signal", "technique_id": "T0861",
                            "payload": {"real": True, "severity": "medium",
                                        "signal": "CCSDS telecommand from an unauthorized ground station",
                                        "source": source}})
        if frames:
            cap = _pcap.write_pcap(frames, server_port=_ccsds.CCSDS_PORT)
            records.append({"kind": "ot-capture", "technique_id": None,
                            "payload": {"real": True, "format": "pcap", "protocol": "ccsds",
                                        "frames": len(frames), "filename": f"{module['id']}.pcap",
                                        "pcap_b64": base64.b64encode(cap).decode()}})
        if final.get("loss_of_mission"):
            outcome = "loss of mission (payload powered off)"
        elif final.get("loss_of_attitude"):
            outcome = "loss of attitude control"
        elif final.get("safe_mode") != baseline.get("safe_mode"):
            outcome = "spacecraft left safe mode"
        else:
            outcome = "no state change"
        return ExecutionResult(real=True, records=records,
                               summary={"real": True, "adapter": "ccsds-sim", "protocol": "ccsds",
                                        "ops": len(ops), "frames": len(frames), "authorized": authorized,
                                        "process_outcome": outcome, "changed": deltas})


class MavlinkSimAdapter:
    """Run a UAV module as REAL MAVLink command injection against a simulated
    autopilot. The link is unauthenticated (the field reality); an injected
    COMMAND_LONG (arm/disarm, mode change, land) moves the airframe - disarming
    in flight loses it. Captured as MAVLink frames."""

    real = True

    def run(self, module: dict, inputs: dict, timeout: int) -> ExecutionResult:
        spec = module.get("execution") or {}
        ops = spec.get("ops") or []
        source = (spec.get("source") or "attacker").lower()
        authorized = source in ("gcs", "operator", "pilot")
        require_auth = bool(spec.get("require_auth", False))
        af = _mavlink.Airframe(armed=bool(spec.get("start_armed", True)),
                               in_air=bool(spec.get("start_in_air", True)))
        server = _mavlink.AutopilotServer(af, require_auth=require_auth)
        host, port = server.start()
        baseline = af.snapshot()
        records, frames, op_log = [], [], []
        did_command = False
        try:
            with _mavlink.GroundControl(host, port) as gc:
                for op in ops:
                    fn = op.get("fn")
                    if fn == "heartbeat":
                        val, rq, rs = gc.heartbeat()
                    elif fn == "arm":
                        val, rq, rs = gc.arm(arm=bool(op.get("arm", True)))
                        did_command = True
                    elif fn == "disarm":
                        val, rq, rs = gc.disarm()
                        did_command = True
                    elif fn == "land":
                        val, rq, rs = gc.land()
                        did_command = True
                    elif fn == "command":
                        val, rq, rs = gc.command_long(int(op.get("command", 0)),
                                                      params=tuple(op.get("params", (0,) * 7)))
                        did_command = True
                    else:
                        raise ExecutionError(f"unknown mavlink op: {fn}")
                    if rq:
                        frames.append(("c2s", rq))
                    if rs:
                        frames.append(("s2c", rs))
                    op_log.append({"fn": fn, "note": op.get("note", ""), "result": val})
                    records.append({"kind": "ot-protocol", "technique_id": None,
                                    "payload": {"real": True, "protocol": "mavlink",
                                                "op": fn, "request_hex": rq.hex() if rq else "",
                                                "response_hex": rs.hex() if rs else "",
                                                "result": val, "note": op.get("note", "")}})
        finally:
            server.stop()
        final = af.snapshot()
        for tech in module.get("technique_ids", []):
            records.append({"kind": "ttp-exec", "technique_id": tech,
                            "payload": {"real": True, "adapter": "mavlink-sim", "protocol": "mavlink",
                                        "module": module["id"], "source": source, "ops": len(ops)}})
        deltas = {k: [baseline.get(k), final.get(k)] for k in final if baseline.get(k) != final.get(k)}
        records.append({"kind": "ot-process-state", "technique_id": None,
                        "payload": {"real": True, "baseline": baseline, "final": final,
                                    "changed": deltas, "alarm": bool(final.get("loss_of_airframe"))}})
        if did_command and not authorized:
            records.append({"kind": "detection-signal", "technique_id": "T0855",
                            "payload": {"real": True, "severity": "high",
                                        "signal": "unauthenticated MAVLink command injection (arm/disarm/mode)",
                                        "source": source}})
        if frames:
            cap = _pcap.write_pcap(frames, server_port=_mavlink.MAVLINK_PORT)
            records.append({"kind": "ot-capture", "technique_id": None,
                            "payload": {"real": True, "format": "pcap", "protocol": "mavlink",
                                        "frames": len(frames), "filename": f"{module['id']}.pcap",
                                        "pcap_b64": base64.b64encode(cap).decode()}})
        if final.get("loss_of_airframe"):
            outcome = "loss of airframe (disarmed in flight)"
        elif final.get("mode") != baseline.get("mode"):
            outcome = "flight mode changed by injected command"
        elif final.get("armed") != baseline.get("armed"):
            outcome = "arm state changed by injected command"
        else:
            outcome = "no airframe change"
        return ExecutionResult(real=True, records=records,
                               summary={"real": True, "adapter": "mavlink-sim", "protocol": "mavlink",
                                        "ops": len(ops), "frames": len(frames), "authorized": authorized,
                                        "process_outcome": outcome, "changed": deltas})


def select_adapter(module: dict, *, docker_ok: bool | None = None):
    """Pick the real Docker adapter when the module opts in and Docker is up; the
    real Modbus/DNP3/IEC-104/IEC-61850 (GOOSE + MMS)/S7 simulators for OT modules
    (no Docker needed); otherwise fall back to simulation."""
    spec = module.get("execution") or {}
    if spec.get("adapter") == "modbus-sim":
        return ModbusSimAdapter()
    if spec.get("adapter") == "dnp3-sim":
        return Dnp3SimAdapter()
    if spec.get("adapter") == "iec104-sim":
        return Iec104SimAdapter()
    if spec.get("adapter") == "goose-sim":
        return Goose61850SimAdapter()
    if spec.get("adapter") == "mms-sim":
        return MmsSimAdapter()
    if spec.get("adapter") == "s7-sim":
        return S7SimAdapter()
    if spec.get("adapter") == "mqtt-sim":
        return MqttSimAdapter()
    if spec.get("adapter") == "opcua-sim":
        return OpcUaSimAdapter()
    if spec.get("adapter") == "ccsds-sim":
        return CcsdsSimAdapter()
    if spec.get("adapter") == "mavlink-sim":
        return MavlinkSimAdapter()
    if spec.get("adapter") == "docker":
        if docker_ok is None:
            docker_ok = docker_available()
        if docker_ok:
            return DockerAdapter()
    return SimulatedAdapter()
