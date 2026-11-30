# On-Prem Runbook — CyberRange on a Proxmox box (Linux + Windows)

A step-by-step operational guide for standing up CyberRange on-premises on a
single server, with **real Linux and Windows targets** provisioned per range.

For **how much hardware** to buy (one box vs a cluster, RAM sizing) and **cloud
testing** (e.g. Google Cloud nested virtualization), see
[../DEPLOYMENT_SIZING.md](../DEPLOYMENT_SIZING.md).

---

## How the tier is selected

The control plane picks its target tier from the **environment**, not from code
(`backend/cyberrange/provisioners/__init__.py`):

- `CR_PROXMOX_*` configured → **Proxmox VM tier** (real Windows + Linux VMs).
- otherwise → **container tier** (Linux-only Docker targets).

So this runbook is entirely "set the right env vars and build the templates they
point at." `GET /api/health` reports which tier is live and why. A
misconfiguration does **not** silently downgrade — it is reported.

> Linux-only labs and **all the OT protocol attacks** (Modbus, DNP3, IEC‑104,
> IEC‑61850 GOOSE) run on the container tier / in the control plane and need
> none of the VM setup below. Do this only for real Windows/AD and OT Windows
> HMI targets.

---

## Prerequisites

- [ ] A server sized per [DEPLOYMENT_SIZING.md](../DEPLOYMENT_SIZING.md)
      (one box is fine; RAM is the constraint — size it to the peak number of
      concurrent Windows VMs).
- [ ] CPU virtualization enabled (VT-x/AMD-V); **nested virtualization** if the
      host is itself a VM (e.g. a GCP `n2` with `--enable-nested-virtualization`).
- [ ] Proxmox VE install media.
- [ ] Windows installation media + licensing (your own eval/MAK/KMS).
- [ ] A host/VM to run the control plane (can be a small VM/LXC on the same box).

---

## Step 1 — Prepare the Proxmox host

1. Install **Proxmox VE** (Debian-based; sets up KVM + LXC).
2. Make the bridge **VLAN-aware** — the platform isolates each range on its own
   VLAN (`vlan_base + crc32(range_id) % 500`). In `/etc/network/interfaces`:
   ```
   auto vmbr0
   iface vmbr0 inet static
       address  10.0.0.2/24
       bridge-ports eno1
       bridge-vlan-aware yes
       bridge-vids 2-4094
   ```
   Reload networking. (The conformance script warns if `vmbr0` is not
   VLAN-aware; range isolation depends on it.)
3. Create storage on **NVMe** — a ZFS pool or LVM-thin, so clones are **linked**
   (fast, low-disk) and a range reset is a **snapshot rollback**.

## Step 2 — Create the service account (API token)

A least-privilege token the control plane authenticates with:
```
pveum role add CyberRange -privs "VM.Allocate VM.Clone VM.Config.Disk \
  VM.Config.Network VM.Config.Options VM.Monitor VM.PowerMgmt VM.Snapshot \
  VM.GuestAgent.Audit VM.GuestAgent.Unrestricted Datastore.AllocateSpace Datastore.Audit"
pveum user add svc@pve
pveum aclmod / -user svc@pve -role CyberRange
pveum user token add svc@pve cyberrange --privsep 0
```
Record the printed **token id** (`svc@pve!cyberrange`) and **secret** — the
secret is shown once.

## Step 3 — Build the golden templates (Linux + Windows)

Build each target OS once, install the **QEMU guest agent** (the platform execs
behavior modules through it), generalize, convert to a **template**, and record
the VMID. A range clones **both OSes** from these into one VLAN-isolated set.

| Template | Build | Example VMID |
|---|---|---|
| **Linux victim** | Ubuntu/Debian cloud image, `apt install qemu-guest-agent`, enable the agent in VM Options | `9100` |
| **Windows endpoint** | Win10/11, install **VirtIO drivers** + the **guest agent**, then **sysprep /generalize /oobe** | `9101` |
| **Domain controller** (optional) | Windows Server, promote to **AD DS**, install VirtIO + guest agent | `9102` |

Tips:
- Enable the guest agent on each VM (`Options → QEMU Guest Agent → Enabled`) and
  confirm it runs inside the guest before templating.
- Keep templates **generalized** (sysprep on Windows) so each clone gets a unique
  SID/hostname.
- Give templates no internet; targets run air-gapped (default-deny egress).

## Step 4 — Deploy the control plane

Run the app — the included `Dockerfile` (one service) or `python3 -m cyberrange
serve` — with the environment below. Setting `CR_PROXMOX_HOST` switches the tier
to VMs.

```bash
# --- Proxmox tier: identity ---
export CR_PROXMOX_HOST=https://pve.example:8006
export CR_PROXMOX_TOKEN_ID='svc@pve!cyberrange'
export CR_PROXMOX_TOKEN_SECRET='xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'
export CR_PROXMOX_NODE=pve1

# --- templates (at least one; add Windows/DC for the full range) ---
export CR_PROXMOX_TEMPLATE_VICTIM=9100     # Linux
export CR_PROXMOX_TEMPLATE_WINDOWS=9101    # Windows endpoint
export CR_PROXMOX_TEMPLATE_DC=9102         # domain controller (optional)

# --- networking / placement (defaults shown) ---
export CR_PROXMOX_BRIDGE=vmbr0
export CR_PROXMOX_VLAN_BASE=1000
export CR_PROXMOX_VMID_BASE=9000
# export CR_PROXMOX_GUEST_USER=Administrator   # if guest exec runs as a specific user
# export CR_PROXMOX_VERIFY_TLS=0               # lab only: self-signed Proxmox cert

# --- application ---
export CR_ADMIN_PASSWORD='<a strong value>'
export DATABASE_URL='postgresql://cyberrange:...@db/cyberrange'   # multi-user; omit for SQLite
# optional SSO (see ../README.md): CR_OIDC_* or CR_SAML_*
```

### Environment variable reference

| Variable | Required | Meaning |
|---|---|---|
| `CR_PROXMOX_HOST` | yes (for VM tier) | Proxmox API URL, `https://host:8006` |
| `CR_PROXMOX_TOKEN_ID` / `CR_PROXMOX_TOKEN_SECRET` | yes | the API token from Step 2 |
| `CR_PROXMOX_NODE` | yes | Proxmox node name (e.g. `pve1`) |
| `CR_PROXMOX_TEMPLATE_VICTIM` / `_WINDOWS` / `_DC` | ≥1 | template VMIDs (logical targets `victim`, `win-endpoint`, `directory`) |
| `CR_PROXMOX_BRIDGE` | no (`vmbr0`) | VLAN-aware bridge for range NICs |
| `CR_PROXMOX_VLAN_BASE` | no (`1000`) | base VLAN tag; a range gets `base + slot` |
| `CR_PROXMOX_VMID_BASE` | no (`9000`) | base VMID for cloned range VMs |
| `CR_PROXMOX_GUEST_USER` | no | guest user for agent exec |
| `CR_PROXMOX_VERIFY_TLS` | no (`1`) | `0` to accept a self-signed Proxmox cert (lab only) |
| `CR_ADMIN_PASSWORD` | yes | seeds the `admin` login |
| `DATABASE_URL` | no | Postgres DSN for multi-user; SQLite if unset |

## Step 5 — Validate before go-live

```bash
cd backend && python3 ../scripts/proxmox_conformance.py
```
It drives a throwaway range through the whole lifecycle on your host and prints
PASS / FAIL / SKIP per step:
- preflight (token, templates, VLAN-aware bridge)
- provision (clone the range targets)
- primary target running
- guest-agent command exec
- foothold persistence across execs
- snapshot reset to clean state
- Windows guest exec + PowerShell, DC (AD) reachable — if those templates are set
- teardown removes every VM

A fully-PASS run means the box is ready. Fix any FAIL and re-run (it is safe to
re-run; it creates and destroys its own VMs).

## Step 6 — First use

1. Open the app and sign in as `admin` with the `CR_ADMIN_PASSWORD` you set.
2. Confirm `GET /api/health` shows `"targets": {"tier": "proxmox", ...}`.
3. In **Admin**, create instructor and trainee accounts (assign roles:
   red / blue / purple / instructor / solo / …).
4. From **Catalog**, launch a scenario → it provisions a per-trainee range with
   the Windows and Linux targets on their own VLAN; drive it through the
   lifecycle (provision → start → run modules → reset).

---

## Day-2 operations

- **Reset a range** — the lifecycle `reset` action rolls every VM back to its
  clean snapshot (fast; no re-clone).
- **Tear down** — `teardown` stops and destroys the range's VMs; the VLAN is
  freed for reuse.
- **Add capacity** — bigger RAM is almost always the answer (size to concurrent
  Windows VMs). Past ~1–1.5 TB on one box, add a second Proxmox node (cluster)
  with shared/Ceph storage; see [DEPLOYMENT_SIZING.md](../DEPLOYMENT_SIZING.md).
- **Slot limit** — ranges take a slot from `crc32(range_id) % 500`; a collision
  is refused (never silently reused). 500 concurrent ranges is the ceiling per
  deployment.

## Troubleshooting (common conformance failures)

| Symptom | Likely cause / fix |
|---|---|
| `preflight: token` FAIL | wrong token id/secret, or the role is missing a privilege from Step 2 |
| `Template '…'` FAIL | VMID is not marked as a template, or the guest agent isn't installed/enabled |
| `VLAN-aware bridge` WARN | `vmbr0` lacks `bridge-vlan-aware yes` — range isolation needs it |
| Guest exec FAIL / times out | guest agent not running inside the guest; on Windows, VirtIO + agent not installed |
| TLS verification error | self-signed Proxmox cert — set `CR_PROXMOX_VERIFY_TLS=0` for a lab, or install a trusted cert |
| `/api/health` shows `tier: docker` | `CR_PROXMOX_*` incomplete — the health payload's `selected` field says why |
