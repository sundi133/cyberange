# On-Prem Deployment & Hardware Sizing

How to run CyberRange fully on-premises with **real Linux and Windows targets**,
how much hardware it takes, and how an engineer builds it end-to-end. Numbers are
grounded in the repository's own topology resource declarations
(`backend/cyberrange/seed/topologies*.json`), not guesses.

---

## 1. Can it all run "in Docker"? (the honest answer)

| Target type | Native Docker on a Linux host? | What CyberRange uses |
|---|---|---|
| **Linux** targets (attacker, app server, sensors, OT field sims) | **Yes** | Docker tier — dense and cheap (~2–4 GB each). `TOPO-DOCKER` is an all-Linux range: ~10 vCPU / 20 GB for 3 targets. |
| **Windows** 10/11 + **Windows Server / AD DS** | **No** — Windows containers need a Windows host and are not full GUI desktops | **KVM/QEMU virtual machines** via the Proxmox VM tier (`provisioners/proxmox.py`). |
| **OT protocols** (Modbus, DNP3, IEC‑104, IEC‑61850 GOOSE) | n/a | Run **in the control plane** (`cyberrange/otsim/`) — **no target hardware at all**. |

**You cannot run full Windows desktops as native Docker containers on a Linux
host.** A real cyber range needs genuine Windows endpoints and an Active
Directory domain, which means virtualization.

There is a middle path worth knowing — **`dockur/windows`** runs a full Windows
VM via QEMU *inside* a container, so Windows becomes "Docker-managed." It's fine
for a lab, but it is still a KVM VM with KVM's RAM cost. The production-grade path
this platform is built for is the **Proxmox VM tier**: VLAN-per-range isolation,
linked-clone provisioning, `qemu-guest-agent` command execution, and
snapshot-based reset.

**The expert's architecture is therefore a hybrid:**
- **Containers** for Linux labs and OT field sims (dense, disposable).
- **KVM VMs** for Windows / AD and the OT Windows HMIs (where RAM is spent).
- **Control plane** processes the OT protocol attacks with no targets at all.

---

## 2. What a range actually costs (from the repo's topologies)

| Topology | Targets | vCPU | RAM | Windows VMs |
|---|---|---:|---:|---:|
| `TOPO-DOCKER` (Linux-only lab) | 3 | 10 | 20 GB | 0 |
| `TOPO-STD5` (standard IT range: attacker, 2× Windows, Linux app, SOC console) | 5 | 12 | 28 GB | 2 |
| `TOPO-ICS-POWER` (substation OT range) | 7 | 16 | 36 GB | 2 |
| `TOPO-ICS-MFG` (manufacturing + SIS) | 6 | 16 | 34 GB | 2 |
| `TOPO-ICS-WATER` (water/wastewater OT range) | 9 | 20 | 45 GB | 3 |

**RAM is the binding constraint.** CPU overcommits comfortably at 3–4:1; RAM does
**not** for Windows VMs (KSM/ballooning recovers only ~20–30%). Size RAM for the
*sum of concurrently running Windows VMs*, and that is essentially your bill of
materials.

---

## 3. Hardware sizing

Sized against the BOM's "one training room, up to 20 trainee workstations."

| Deployment | Concurrency | CPU (physical cores) | RAM | Storage | Network |
|---|---|---:|---:|---|---|
| **Pilot** — Linux labs + OT sims, shared ranges, no Windows VMs | a handful of container ranges | 8–16 | 32–64 GB | 500 GB NVMe | 1 GbE |
| **20-seat room, *shared* ranges** (recommended starting point) | a few concurrent full ranges; trainees team up | 32–48 | **256–512 GB** | 2–4 TB NVMe | 10 GbE + VLAN |
| **20 *fully isolated* STD5 ranges at once** (worst case) | 20 × (12 vCPU / 28 GB) | 64+ (with 3–4:1 CPU overcommit) | **~640 GB usable → 768 GB–1 TB** | 4–8 TB NVMe | 10 GbE + VLAN |

Notes:
- **Don't buy for the worst case.** Most 20-seat rooms run *shared* ranges (one
  range, a team of trainees), so the middle row — **one server, ~32–48 cores,
  ~384 GB RAM, 2–4 TB NVMe, 10 GbE** — is the right buy.
- **NVMe is non-negotiable.** Twenty Windows VMs booting at once is an IOPS storm;
  linked clones on ZFS/LVM-thin + SSD keep provision/reset fast.
- Scale **horizontally**: a 2–3 node Proxmox cluster beats one oversubscribed box
  for the worst-case tier.

---

### Can it all be one box?

**Yes.** For a single training room, one server is the recommended deployment —
Proxmox VE (or KVM) on a single node runs the control plane, the Linux
containers, the Windows/AD VMs and the OT sims together. You only need more than
one box when you cross a single machine's RAM ceiling or you want
high-availability.

| One-box build | Hosts | Spec |
|---|---|---|
| **Shared-range 20-seat room** (recommended) | control plane + a few concurrent full ranges | 1 socket, **32–48 cores**, **384 GB RAM**, 2–4 TB NVMe, 10 GbE + VLAN — a 1U/2U server |
| **20 fully isolated ranges on one box** (worst case) | 20 × `TOPO-STD5` | dual socket, **64–96 cores**, **~1 TB RAM**, 4–8 TB NVMe (ZFS), dual 10/25 GbE |

**Where one box stops:** a dual-socket server scales to ~1–1.5 TB RAM before cost
runs away — roughly **35–50 concurrent full Windows ranges**. Past that, or if a
single hardware failure must not take down all training, move to a **2–3 node
Proxmox cluster** with shared/Ceph storage.

**One-box caveats to plan for:**
- **Single point of failure** — use ECC RAM, redundant PSUs, a UPS, and keep
  templates/backups off-box.
- **Boot storms** — 20 Windows VMs starting at once hammers one NVMe/CPU; stagger
  provisioning and rely on linked clones on fast NVMe.
- **Noisy neighbours** — set per-VM CPU/RAM limits (Proxmox enforces them) so one
  range can't starve another.

## 4. End-to-end build

1. **Virtualization layer.** Install **Proxmox VE** (the provisioner targets it
   directly) or libvirt/KVM. Enable VT-x/AMD-V, and nested virtualization if the
   host is itself a VM.
2. **Golden templates (once).** Build and **sysprep** Win10/11 and Windows Server
   (AD DS) templates with **VirtIO drivers + `qemu-guest-agent`** (the platform
   execs modules through the guest agent). Add Kali/attacker, an Ubuntu app, and
   a Wazuh/Suricata/Zeek SOC console. Use **linked clones** for fast, low-disk
   per-range provisioning.
3. **Networking.** A VLAN-aware bridge (`vmbr0`), **VLAN-per-range** (the
   provisioner assigns `vlan_base + crc32(range_id) % 500`), **default-deny
   egress** so targets are air-gapped, and a separate management network.
4. **Storage.** ZFS or LVM-thin with linked clones + per-range **snapshots**, so
   "reset range" is a rollback to a clean snapshot. Put it on NVMe.
5. **Split the tiers.** Keep Linux-only labs on the **Docker tier** so RAM-heavy
   VM slots are reserved for Windows/AD and OT HMIs. OT protocol attacks need no
   targets.
6. **Control plane.** One small VM/container (2 vCPU / 4 GB), with **PostgreSQL**
   for multi-user (SQLite is fine for a single instructor).
7. **Windows licensing.** Budget **KMS/MAK** — a real line item for a room of
   Windows VMs.
8. **Validate before go-live.** Run **`scripts/proxmox_conformance.py`**. It
   drives a throwaway range through the full lifecycle on your actual host —
   clone → guest-agent exec → foothold persistence → snapshot reset → teardown,
   including the Windows and domain-controller templates — and reports PASS / FAIL
   / SKIP per step. A clean run means the host is ready.

---

## 5. Testing on a cloud VM (e.g. Google Cloud)

You can test on a single cloud VM. The catch is the **same hybrid split** — and
one cloud-specific gotcha: to run the **Windows/AD VM tier you need nested
virtualization**, which not every instance type offers.

**Two ways to test, cheapest first:**

### A. Most of the platform — no nested virtualization (cheap)
Everything except the Windows/AD **VM** tier runs on an ordinary VM with Docker:
the control plane and UI, SSO, the Linux Docker ranges, and **all of the live OT
protocol work** (Modbus, DNP3, IEC‑104, IEC‑61850 GOOSE — they run in the control
plane, no targets). This needs **no special instance**.

- GCP: `e2-standard-4` (4 vCPU / 16 GB) or `e2-standard-8` (8 vCPU / 32 GB) +
  a ~100–200 GB balanced persistent disk.
- Rough on-demand cost (us‑central1, **approximate — check the pricing
  calculator**): e2‑standard‑4 ≈ **$0.13/hr (~$97/mo)**, e2‑standard‑8 ≈
  **$0.27/hr (~$195/mo)**. **Stop the VM when idle and you pay by the hour** — an
  afternoon of testing is a few dollars. On **Spot/preemptible** it's ~60–90 %
  cheaper, which is ideal for throwaway testing.

### B. Also exercise the Windows / AD VM tier — needs nested virtualization
To clone real Windows + domain-controller VMs you must run KVM *inside* the cloud
VM, so:

- **Pick an Intel machine type that supports nested virtualization** (GCP: N1/N2/
  C2/M-series Intel — **not** E2, **not** AMD, **not** Arm/Tau) and **enable the
  nested-virtualization license** on the image
  (`--enable-nested-virtualization`).
- Size RAM for the nested Windows VMs: one `TOPO-STD5` range ≈ 28 GB, so a
  `n2-standard-16` (16 vCPU / 64 GB) comfortably runs the host + a range or two.
- Install Proxmox VE or libvirt/KVM on it, build the Windows templates (your own
  Windows eval/MAK media — GCP's per-vCPU Windows licence does **not** apply to a
  Windows guest you boot yourself inside the VM), and run
  `scripts/proxmox_conformance.py`.
- Rough on-demand cost (**approximate**): `n2-standard-16` ≈ **$0.78/hr
  (~$566/mo)**; on **Spot** ≈ **$0.19–0.25/hr**. Because it's for a test, **start
  it, run the conformance script and a range for an afternoon, then stop it** —
  on the order of **$1–5 per test session**, not the monthly figure. Add a
  persistent SSD (~$0.10–0.17/GB‑month; 200 GB ≈ $20–34/mo) if you want templates
  to survive stop/start.

**Recommendation for a first test:** start with **A** on an `e2-standard-8` Spot
VM to validate the control plane, UI, Linux labs and the entire OT protocol suite
for a few dollars; only move to **B** (an `n2` with nested virtualization) when
you specifically need to prove the Windows/AD VM range end-to-end. Nested
virtualization carries a performance penalty, so treat **B** as a functional
proof, not a benchmark — real sizing numbers come from bare metal or a dedicated
hypervisor host (Section 3).

> Prices above are approximate and change by region and over time; confirm with
> the provider's pricing calculator before committing.

## 6. Setup runbook (one box, Linux + Windows)

Step by step, using the environment variables the Proxmox tier actually reads
(`backend/cyberrange/provisioners/proxmox.py`). The tier is chosen by
environment, not code: set `CR_PROXMOX_*` and the VM tier goes live; leave it
unset and the control plane uses the container tier. `/api/health` reports which
tier is live and why.

### 6.1 Prepare the host
1. Install **Proxmox VE** on the server (Debian-based; the installer sets up
   KVM + LXC).
2. **VLAN-aware bridge** — the platform isolates each range on its own VLAN, so
   `vmbr0` must be VLAN-aware. In `/etc/network/interfaces`:
   ```
   auto vmbr0
   iface vmbr0 inet static
       address  10.0.0.2/24
       bridge-ports eno1
       bridge-vlan-aware yes
       bridge-vids 2-4094
   ```
   (The conformance script warns if the bridge is not VLAN-aware.)
3. **Storage** — a ZFS pool or LVM-thin on NVMe, so clones are linked and
   `reset` is a snapshot rollback.

### 6.2 Service account (API token)
Create a least-privilege token the control plane uses:
```
pveum role add CyberRange -privs "VM.Allocate VM.Clone VM.Config.Disk \
  VM.Config.Network VM.Config.Options VM.Monitor VM.PowerMgmt VM.Snapshot \
  VM.GuestAgent.Audit VM.GuestAgent.Unrestricted Datastore.AllocateSpace Datastore.Audit"
pveum user add svc@pve
pveum aclmod / -user svc@pve -role CyberRange
pveum user token add svc@pve cyberrange --privsep 0
```
Note the printed **token id** (`svc@pve!cyberrange`) and **secret**.

### 6.3 Golden templates (Linux + Windows together)
Build one of each, install `qemu-guest-agent` (the platform execs modules through
it), then convert to a template and record the VMID:
- **Linux victim** — Ubuntu/Debian + `qemu-guest-agent`. → VMID e.g. `9100`
- **Windows endpoint** — Win10/11 + **VirtIO drivers** + the **guest agent**,
  then **sysprep**/generalize. → VMID e.g. `9101`
- **Domain controller** (optional) — Windows Server with **AD DS** + guest agent.
  → VMID e.g. `9102`

A range clones **both OSes** from these into one VLAN-isolated set — Windows VMs
and the Linux target side by side.

### 6.4 Deploy the control plane
Run the app (container from the included `Dockerfile`, or `python3 -m cyberrange
serve`), pointing it at Proxmox and the template VMIDs:
```
# identity / tier
export CR_PROXMOX_HOST=https://pve.example:8006
export CR_PROXMOX_TOKEN_ID='svc@pve!cyberrange'
export CR_PROXMOX_TOKEN_SECRET='xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'
export CR_PROXMOX_NODE=pve1
# templates (at least one; add Windows/DC for the full range)
export CR_PROXMOX_TEMPLATE_VICTIM=9100
export CR_PROXMOX_TEMPLATE_WINDOWS=9101
export CR_PROXMOX_TEMPLATE_DC=9102
# networking / placement (defaults shown)
export CR_PROXMOX_BRIDGE=vmbr0
export CR_PROXMOX_VLAN_BASE=1000
export CR_PROXMOX_VMID_BASE=9000
# app
export CR_ADMIN_PASSWORD='<a strong value>'
export DATABASE_URL='postgresql://cyberrange:...@db/cyberrange'   # Postgres for multi-user; omit for SQLite
# optional SSO (see README): CR_OIDC_* or CR_SAML_*
```
For TLS on a self-signed Proxmox, set `CR_PROXMOX_VERIFY_TLS=0` (lab only), and
for a non-default guest exec user set `CR_PROXMOX_GUEST_USER`.

### 6.5 Validate before go-live
```
cd backend && python3 ../scripts/proxmox_conformance.py
```
It drives a throwaway range through the whole lifecycle on your host — preflight,
clone, guest-agent exec, foothold persistence, snapshot reset, Windows + DC
exec, teardown — and prints PASS / FAIL / SKIP per step. A clean run means the
box is ready.

### 6.6 First use
Open the app, sign in as `admin` (the `CR_ADMIN_PASSWORD` you set), confirm
`/api/health` shows `"tier": "proxmox"`, create instructor/trainee users in
**Admin**, then launch a scenario from **Catalog** — it provisions a per-trainee
range with the Windows and Linux targets on their own VLAN.

> Linux-only labs and all the OT protocol attacks don't need the VM tier — they
> run on the container tier / in the control plane. You only need the Proxmox
> setup above for the real Windows/AD (and OT Windows HMI) targets.

## 7. Summary

Fully on-prem is straightforward and the platform is architected for it — but plan
for a **hybrid of Linux containers and Windows KVM VMs**, not "all Docker," and
**size RAM to your concurrent-Windows-VM count**. For the quoted 20-seat room with
shared ranges, the expert's starting bill of materials is **one server: ~32–48
cores, ~384 GB RAM, 2–4 TB NVMe, 10 GbE with VLAN support**, validated with the
bundled Proxmox conformance script.
