"""DFIR & malware-analysis lab generator (QR 5).

Self-contained, deterministically gradeable labs for digital forensics and
incident response and for malware analysis, feeding the same Practice Arena as
the rest of the lab library. Every lab embeds its artefact in the prompt (a
strings dump, a hex header, a synthetic sandbox report, a process table, a query
log, EXIF metadata, ...) and has a single verifiable answer (the flag) that a
player derives by actually doing the analysis.

SAFETY: every artefact here is synthetic and benign. Nothing executes - the
"malware" is a short printable stand-in (EICAR-style), the "PE header" is a
hand-built byte string, the captures are descriptions. The platform never runs
live malware; these labs exercise the analyst's method, not a detonation.

Families (QR 5):
  * malware-analysis - static (strings/hash/PE triage), dynamic (behavioural
    report), reverse engineering (crack-me)
  * forensics        - disk (carving / ADS), memory (injection / process
    anomaly), network (capture triage), database (SQLi), multimedia (deepfake)
"""

from __future__ import annotations

import base64
import codecs
import hashlib

_POINTS = {"easy": 150, "medium": 250, "hard": 350}


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _xor_hex(plaintext: str, key: int) -> str:
    return "".join(f"{b ^ key:02x}" for b in plaintext.encode())


def generate_dfir_labs() -> list[dict]:
    """Return DFIR/malware challenge dicts (same shape as labs.generate_labs)."""
    labs: list[dict] = []

    def add(title, flag, *, category, difficulty, prompt, hint, technique_id=""):
        labs.append({
            "title": title, "flag": str(flag), "category": category,
            "points": _POINTS[difficulty], "difficulty": difficulty,
            "technique_id": technique_id, "prompt": prompt, "hint": hint,
        })

    # ---- Malware: static analysis ----
    c2_host = "c2.telemetry-sync.net"
    strings_dump = "\n".join([
        "!This program cannot be run in DOS mode.", "GetProcAddress", "LoadLibraryA",
        "VirtualAlloc", "InternetOpenUrlA", f"CFG={_b64('http://' + c2_host + '/beacon')}",
        "RegSetValueExA", "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "cmd.exe /c ", "ThisIsABenignSyntheticSample",
    ])
    add("Static triage: pull the C2 from the strings", c2_host,
        category="malware-analysis", difficulty="medium", technique_id="T1071",
        prompt=("`strings` over a (benign, synthetic) sample yields the lines below. "
                "One config value is base64-encoded. Decode it and submit the C2 "
                "**hostname** only (no scheme, no path).\n\n```\n" + strings_dump + "\n```"),
        hint="The CFG= line is base64; decode it, then take the host out of the URL.")

    sample = "X5O!CYBERRANGE-BENIGN-MALWARE-ANALYSIS-SAMPLE!$"
    sha = hashlib.sha256(sample.encode()).hexdigest()
    add("Hash the sample (SHA-256)", sha,
        category="malware-analysis", difficulty="easy", technique_id="T1204",
        prompt=("Compute the SHA-256 of this exact sample content (the bytes between "
                "the quotes, no trailing newline) and submit the lowercase hex digest:\n\n"
                f"`\"{sample}\"`"),
        hint="echo -n '...' | sha256sum  — mind the trailing newline.")

    # A tiny hand-built PE-ish header: 'MZ' ... PE\0\0, Machine=0x8664, 3 sections.
    pe_hex = ("4d5a90000300000004000000ffff0000  ; MZ DOS header\n"
              "50450000 6486 0300  ; 'PE\\0\\0'  Machine=0x8664  NumberOfSections=0x0003\n"
              "0b02 ... optional header ...  Subsystem=0x0002 (GUI)")
    add("PE triage: how many sections?", "3",
        category="malware-analysis", difficulty="easy", technique_id="T1027",
        prompt=("A PE file header dumps as below. Read the COFF header and submit the "
                "**number of sections** (decimal).\n\n```\n" + pe_hex + "\n```"),
        hint="NumberOfSections is the 16-bit field right after the 2-byte Machine field.")
    add("PE triage: target architecture", "x86-64",
        category="malware-analysis", difficulty="easy", technique_id="T1027",
        prompt=("From the same PE header above, the COFF Machine field is 0x8664. "
                "Submit the CPU architecture it denotes (e.g. x86, x86-64, ARM64)."),
        hint="0x014c is x86, 0x8664 is the 64-bit Intel/AMD architecture, 0xAA64 is ARM64.")

    # ---- Malware: dynamic / behavioural ----
    sandbox = (
        '{\n  "sample": "invoice_q3.doc.exe",\n'
        '  "behaviours": [\n'
        '    {"api": "RegSetValueExA", "key": "HKCU\\\\...\\\\CurrentVersion\\\\Run",'
        ' "value": "updater", "data": "%APPDATA%\\\\svc.exe"},\n'
        '    {"api": "CreateProcessA", "cmd": "vssadmin delete shadows /all /quiet"},\n'
        '    {"api": "CryptEncrypt", "files_touched": 1423, "ext_added": ".locked"},\n'
        '    {"net": "POST http://' + c2_host + '/key"}\n  ]\n}'
    )
    add("Behavioural: persistence technique", "T1547.001",
        category="malware-analysis", difficulty="medium", technique_id="T1547.001",
        prompt=("This synthetic sandbox report captures a run. Identify the ATT&CK "
                "**sub-technique** used for persistence and submit its ID (T####.###).\n\n"
                "```json\n" + sandbox + "\n```"),
        hint="A value written under ...\\CurrentVersion\\Run is a Registry Run Key autostart.")
    add("Behavioural: primary impact technique", "T1486",
        category="malware-analysis", difficulty="medium", technique_id="T1486",
        prompt=("From the same sandbox report, the sample encrypts 1423 files, appends "
                "`.locked`, and deletes shadow copies. Submit the ATT&CK technique ID "
                "for its primary impact."),
        hint="Mass file encryption for extortion is Data Encrypted for Impact.")

    # ---- Malware: reverse engineering (crack-me) ----
    secret_pw = "r3dteam_rulez"
    rot = codecs.encode(secret_pw, "rot_13")
    add("Crack-me: defeat the ROT13 check", secret_pw,
        category="malware-analysis", difficulty="medium", technique_id="T1140",
        prompt=("A keygen-me validates the password with:\n\n"
                f"```\nif rot13(input) == \"{rot}\":\n    print(\"ACCESS GRANTED\")\n```\n\n"
                "Submit the password that passes the check."),
        hint="ROT13 is its own inverse: rot13 the compared string.")
    xor_key = 0x42
    xor_plain = "flag_xored_ok"
    xor_ct = _xor_hex(xor_plain, xor_key)
    add("Crack-me: single-byte XOR", xor_plain,
        category="malware-analysis", difficulty="medium", technique_id="T1140",
        prompt=("An embedded string is obfuscated with a single-byte XOR key `0x42`. "
                f"The ciphertext (hex) is:\n\n`{xor_ct}`\n\n"
                "Decode it and submit the plaintext."),
        hint="XOR each byte with 0x42; XOR is symmetric.")

    # ---- Forensics: disk ----
    mft = (
        "Seq  Flags     Size   Name\n"
        "-----------------------------------------\n"
        "0001 FILE/USED  4096  budget.xlsx\n"
        "0002 FILE/USED   812  readme.txt\n"
        "0003 FILE/DEL    220  ~staging\\exfil_20240714.7z   (deleted, resident)\n"
        "0004 FILE/USED   640  report.docx\n"
        "0004:ADS         48   report.docx:do_not_open.ps1  (alternate data stream)\n"
    )
    add("Disk forensics: recover the deleted archive name", "exfil_20240714.7z",
        category="forensics", difficulty="medium", technique_id="T1560",
        prompt=("An NTFS $MFT excerpt is below. One entry is marked deleted (FILE/DEL). "
                "Submit the **filename** of the deleted staging archive.\n\n```\n" + mft + "\n```"),
        hint="Look for the FILE/DEL flag; the name survives in the resident record.")
    add("Disk forensics: find the hidden stream", "report.docx:do_not_open.ps1",
        category="forensics", difficulty="hard", technique_id="T1564.004",
        prompt=("From the same $MFT excerpt, a payload is hidden in an NTFS alternate "
                "data stream (ADS). Submit the full ADS name (file:stream)."),
        hint="An ADS is written as filename:streamname.")

    # ---- Forensics: memory ----
    proclist = (
        "PID   PPID  Name          Path                               Notes\n"
        "------------------------------------------------------------------------\n"
        "  4     0   System        -\n"
        "624     4   smss.exe      C:\\Windows\\System32\\smss.exe\n"
        "712   624   services.exe  C:\\Windows\\System32\\services.exe\n"
        "880   712   svchost.exe   C:\\Windows\\System32\\svchost.exe\n"
        "1337  2044  svchost.exe   (no image on disk)   RWX private region, no services parent\n"
        "2044  712   winword.exe   C:\\Program Files\\...\\WINWORD.EXE\n"
    )
    add("Memory forensics: spot the injected process", "1337",
        category="forensics", difficulty="hard", technique_id="T1055",
        prompt=("A triage process list from a memory image is below. One svchost.exe is "
                "injected/hollowed: it has no image on disk, an RWX private region, and "
                "the wrong parent. Submit its **PID**.\n\n```\n" + proclist + "\n```"),
        hint="Legit svchost.exe is parented by services.exe (PID 712) and backed by a file.")
    add("Memory forensics: anomalous parent", "winword.exe",
        category="forensics", difficulty="medium", technique_id="T1055",
        prompt=("From the same process list, which **parent process** spawned the "
                "injected svchost.exe (PID 1337)? Submit the parent's image name."),
        hint="Follow PPID 2044 back to its Name.")

    # ---- Forensics: network ----
    add("Network forensics: identify the OT write", "0x05",
        category="forensics", difficulty="medium", technique_id="T0855",
        prompt=("A captured OT frame from 10.40.3.66 to the PLC on TCP/502 carries a "
                "Modbus PDU beginning `05 00 00 FF 00`. Submit the Modbus **function "
                "code** (hex, e.g. 0x03) this frame uses."),
        hint="The function code is the first PDU byte; 0x05 is Write Single Coil.")
    beacon_log = (
        "10:00:03  10.0.5.21 -> 185.22.9.4:443  512B\n"
        "10:01:03  10.0.5.21 -> 185.22.9.4:443  512B\n"
        "10:02:03  10.0.5.21 -> 185.22.9.4:443  512B\n"
        "10:03:03  10.0.5.21 -> 185.22.9.4:443  512B\n"
    )
    add("Network forensics: beacon interval (seconds)", "60",
        category="forensics", difficulty="easy", technique_id="T1071",
        prompt=("A connection log shows a host calling out on a fixed cadence. Submit the "
                "beacon **interval in seconds**.\n\n```\n" + beacon_log + "\n```"),
        hint="Subtract consecutive timestamps; the jitter is zero.")

    # ---- Forensics: database ----
    sqli_log = (
        "SELECT id,title FROM articles WHERE id=5\n"
        "SELECT id,title FROM articles WHERE id=5 UNION SELECT username,password "
        "FROM users-- -\n"
        "SELECT id,title FROM articles WHERE id=5 UNION SELECT card_no,cvv "
        "FROM payment_cards-- -\n"
    )
    add("Database forensics: name the exfiltrated table", "payment_cards",
        category="forensics", difficulty="medium", technique_id="T1190",
        prompt=("A web app query log shows a UNION-based SQL injection. Besides `users`, "
                "which table did the attacker exfiltrate card data from? Submit the "
                "**table name**.\n\n```\n" + sqli_log + "\n```"),
        hint="Read the second UNION SELECT's FROM clause.")

    # ---- Forensics: multimedia / deepfake ----
    exif = (
        "File: ceo_statement.mp4\n"
        "Duration: 00:00:42\n"
        "Make: (none)   Model: (none)\n"
        "CreateDate: 2024:07:14 09:00:00\n"
        "ModifyDate: 2024:07:12 22:13:51   <-- earlier than CreateDate\n"
        "Encoder: Lavf58 (FFmpeg)\n"
        "Software: DeepFaceLab 2.0\n"
    )
    add("Deepfake triage: name the generator", "DeepFaceLab 2.0",
        category="forensics", difficulty="medium", technique_id="T1565",
        prompt=("A suspect video's metadata is below, with a telltale timestamp "
                "inconsistency. Submit the **Software** value that reveals it was "
                "synthetically generated.\n\n```\n" + exif + "\n```"),
        hint="Genuine camera footage is not authored by a face-synthesis tool.")

    return labs


def dfir_summary() -> dict:
    labs = generate_dfir_labs()
    by_cat: dict[str, int] = {}
    for lab in labs:
        by_cat[lab["category"]] = by_cat.get(lab["category"], 0) + 1
    return {"total": len(labs), "by_category": by_cat}
