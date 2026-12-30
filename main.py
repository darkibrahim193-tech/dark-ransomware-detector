#!/usr/bin/env python3
"""DARK RANSOMWARE DETECTOR

Developer: DARK IBRAHIM

Defensive static-analysis tool. It inspects APK files, Android source /
text files, and folders for ransomware-like indicators:

- device-admin abuse and device locking
- file-encryption code (including Python AES-GCM with RSA key wrapping)
  and mass file targeting
- ransom demands and encrypted-file extensions
- persistence, overlay and evasion behaviour

It never executes the file it scans, never modifies it, and makes no
network connections. A high score means "ransomware-like indicators were
found", not mathematical proof that a file is malware.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

TOOL_NAME = "DARK RANSOMWARE DETECTOR"
VERSION = "3.0.2"
DEVELOPER = "DARK IBRAHIM"
TELEGRAM = "https://t.me/Hunter_1B4H14"

MAX_TEXT_BYTES = 5 * 1024 * 1024
MAX_APK_ENTRY_BYTES = 20 * 1024 * 1024
MAX_APK_TOTAL_BYTES = 200 * 1024 * 1024
MAX_APK_ENTRIES = 5000
MAX_FOLDER_FILES = 5000

TEXT_EXTENSIONS = {
    ".java", ".kt", ".kts", ".xml", ".txt", ".md", ".json", ".smali",
    ".py", ".js", ".ts", ".html", ".properties", ".gradle", ".yml", ".yaml",
}
ENCRYPTED_EXTENSIONS = {
    ".locked", ".encrypted", ".crypt", ".crypted", ".ransom", ".enc",
    ".locky", ".zepto", ".cerber",
}
RANSOM_NOTE_HINTS = (
    "decrypt", "ransom", "recover_files", "recover-files",
    "how_to_decrypt", "readme_decrypt", "your_files",
)


@dataclass(frozen=True)
class Indicator:
    id: str
    category: str
    title: str
    severity: str
    points: int
    patterns: tuple
    advice: str


INDICATORS = [
    Indicator(
        "device_admin", "Device Admin Abuse",
        "Device-admin receiver / permission", "high", 18,
        (
            r"BIND_DEVICE_ADMIN",
            r"DEVICE_ADMIN_ENABLED",
            r"DeviceAdminReceiver",
            r"android\.app\.device_admin",
        ),
        "Legitimate apps rarely need device admin. Never grant it to an "
        "unknown app; it can block uninstalling.",
    ),
    Indicator(
        "device_lock", "Device Admin Abuse",
        "Device locking or password reset capability", "critical", 16,
        (
            r"\blockNow\s*\(",
            r"\bresetPassword\s*\(",
            r"DevicePolicyManager[^\n]{0,80}\block",
            r"setPasswordQuality",
        ),
        "Code that can lock the screen or change the device password is "
        "a core ransomware behaviour.",
    ),
    Indicator(
        "file_encryption", "File Encryption",
        "File-encryption cryptography", "medium", 12,
        (
            r"Cipher\.getInstance",
            r"SecretKeySpec",
            r"AES/(?:CBC|ECB|GCM|CTR)",
            r"\bAESGCM\b",
            r"\bencryptFile\b",
            r"\bencrypt_file\b",
            r"ChaCha20|XSalsa20",
        ),
        "Encryption alone can be legitimate. It becomes dangerous when "
        "combined with mass file access, deletion, or a ransom demand.",
    ),
    Indicator(
        "hybrid_key_wrapping", "File Encryption",
        "Hybrid AES + RSA key wrapping", "medium", 10,
        (
            r"\bOAEP\b",
            r"\bMGF1\b",
            r"rsa\.generate_private_key",
            r"load_pem_public_key",
            r"\bwrap(?:ped)?_key\b",
        ),
        "Wrapping a per-file AES key with an RSA public key is the "
        "classic ransomware key scheme: only the attacker's private "
        "key can recover the files. It can be legitimate in backup "
        "software, so it matters most beside a ransom demand or "
        "encrypted-file extensions.",
    ),
    Indicator(
        "mass_file_targeting", "File Targeting",
        "Mass access to user files (photos, downloads, documents)",
        "high", 14,
        (
            r"\bDCIM\b",
            r"DIRECTORY_DOWNLOADS|/Download\b",
            r"DIRECTORY_DOCUMENTS|/Documents\b",
            r"getExternalStorage",
            r"MediaStore\.Files",
            r"Files\.walk|walkTopDown",
            r"\brglob\s*\(",
            r"os\.walk\s*\(",
        ),
        "Ransomware walks shared storage looking for valuable files. "
        "Keep offline backups of photos and documents.",
    ),
    Indicator(
        "delete_originals", "File Encryption",
        "Deleting original files", "high", 10,
        (
            r"Files\.delete",
            r"deleteRecursively",
            r"\.delete\s*\(\s*\)",
            r"\bunlink\s*\(",
            r"os\.remove\s*\(",
            r"delete original",
        ),
        "Encrypt-then-delete-original is the classic ransomware pattern "
        "that leaves only the encrypted copy.",
    ),
    Indicator(
        "ransom_demand", "Ransom Demand",
        "Ransom demand / payment instructions", "critical", 22,
        (
            r"your files (?:have been|are) encrypted",
            r"pay[^\n]{0,60}(?:bitcoin|btc)",
            r"send[^\n]{0,40}\bbtc\b",
            r"(?:bitcoin|btc)[^\n]{0,40}wallet",
            r"\bransom\b",
            r"RANSOM_NOTE",
            r"\bdecryption[ _-]?id\b",
            r"decrypt your files",
            r"\bbc1[a-z0-9]{20,}\b",
        ),
        "Do not pay. Disconnect the device, preserve evidence, and seek "
        "help from a trusted security professional or law enforcement.",
    ),
    Indicator(
        "encrypted_extension", "Ransom Demand",
        "Encrypted-file extension markers", "high", 10,
        (
            r"\.locked\b",
            r"\.encrypted\b",
            r"\.crypt\b",
            r"\.ransom\b",
            r"\.rename\s*\([^\n]{0,100}extension",
        ),
        "Renaming files with a new extension is how many ransomware "
        "families mark what they encrypted.",
    ),
    Indicator(
        "boot_persistence", "Persistence / Evasion",
        "Starts automatically after reboot", "medium", 8,
        (
            r"RECEIVE_BOOT_COMPLETED",
            r"BOOT_COMPLETED",
        ),
        "Boot persistence lets malware survive a restart.",
    ),
    Indicator(
        "overlay", "Persistence / Evasion",
        "Screen-overlay capability", "medium", 8,
        (
            r"SYSTEM_ALERT_WINDOW",
            r"ACTION_MANAGE_OVERLAY_PERMISSION",
            r"TYPE_APPLICATION_OVERLAY",
        ),
        "Overlays can fake a lock screen or cover the real app.",
    ),
    Indicator(
        "broad_storage", "Suspicious Permissions",
        "Broad storage access permission", "medium", 8,
        (
            r"MANAGE_EXTERNAL_STORAGE",
            r"WRITE_EXTERNAL_STORAGE",
            r"READ_EXTERNAL_STORAGE",
        ),
        "All-files access gives an app reach over photos and documents.",
    ),
    Indicator(
        "battery_evasion", "Persistence / Evasion",
        "Battery-optimisation exemption request", "low", 5,
        (
            r"REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
        ),
        "Used to keep malicious background work running.",
    ),
    Indicator(
        "hide_icon", "Persistence / Evasion",
        "Hiding the app icon / component", "high", 8,
        (
            r"COMPONENT_ENABLED_STATE_DISABLED",
            r"setComponentEnabledSetting",
            r"DONT_KILL_APP",
        ),
        "Hiding its icon makes malware harder to find and remove.",
    ),
    Indicator(
        "suspicious_network", "Persistence / Evasion",
        "Hardcoded IP / onion endpoint", "medium", 6,
        (
            r"https?://\d{1,3}(?:\.\d{1,3}){3}",
            r"\.onion\b",
        ),
        "Hardcoded endpoints can be command-and-control or key servers.",
    ),
]

COMBO_BONUSES = [
    (
        {"device_admin", "file_encryption"}, 10,
        "Device admin combined with encryption code",
    ),
    (
        {"file_encryption", "ransom_demand"}, 12,
        "Encryption code combined with a ransom demand",
    ),
    (
        {"device_lock", "ransom_demand"}, 10,
        "Device locking combined with a ransom demand",
    ),
    (
        {"mass_file_targeting", "delete_originals"}, 8,
        "Mass file access combined with deleting originals",
    ),
    (
        {"ransom_demand", "encrypted_extension"}, 15,
        "Ransom demand combined with encrypted-file markers",
    ),
    (
        {"hybrid_key_wrapping", "ransom_demand"}, 12,
        "RSA key wrapping combined with a ransom demand",
    ),
    (
        {"hybrid_key_wrapping", "encrypted_extension"}, 10,
        "RSA key wrapping combined with encrypted-file markers",
    ),
    (
        {"mass_file_targeting", "encrypted_extension"}, 8,
        "Mass file access combined with encrypted-file markers",
    ),
]


# --------------------------------------------------------------------------
# Text / string extraction
# --------------------------------------------------------------------------

_ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def extract_strings(data: bytes) -> str:
    """Extract printable ASCII and UTF-16LE strings from binary data."""
    parts = [match.group().decode("ascii", "ignore")
             for match in _ASCII_STRING_RE.finditer(data)]
    parts.extend(
        match.group().decode("utf-16le", "ignore")
        for match in _UTF16_STRING_RE.finditer(data)
    )
    return "\n".join(parts)


def read_text(path: Path) -> str:
    data = path.read_bytes()[:MAX_TEXT_BYTES]
    text = data.decode("utf-8", errors="ignore")
    if "\x00" in text[:2000]:
        text += "\n" + extract_strings(data)
    return text


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------------
# Indicator matching
# --------------------------------------------------------------------------

def match_indicators(text: str, source: str) -> dict:
    """Return {indicator_id: finding} for indicators present in text."""
    findings = {}
    for indicator in INDICATORS:
        evidence = []
        for pattern in indicator.patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                snippet = match.group(0).strip()
                if snippet and snippet not in evidence:
                    evidence.append(snippet[:100])
        if evidence:
            findings[indicator.id] = {
                "id": indicator.id,
                "category": indicator.category,
                "title": indicator.title,
                "severity": indicator.severity,
                "points": indicator.points,
                "evidence": evidence[:5],
                "sources": [source],
                "advice": indicator.advice,
            }
    return findings


def merge_findings(target: dict, new: dict) -> None:
    for key, finding in new.items():
        if key not in target:
            target[key] = finding
            continue
        existing = target[key]
        for item in finding["evidence"]:
            if item not in existing["evidence"]:
                existing["evidence"].append(item)
        existing["evidence"] = existing["evidence"][:5]
        for source in finding["sources"]:
            if source not in existing["sources"]:
                existing["sources"].append(source)
        existing["sources"] = existing["sources"][:5]


def score_findings(findings: dict) -> tuple:
    score = sum(item["points"] for item in findings.values())
    combos = []
    found_ids = set(findings)
    for required, bonus, label in COMBO_BONUSES:
        if required.issubset(found_ids):
            score += bonus
            combos.append({"label": label, "bonus": bonus})
    return min(score, 100), combos


def verdict_for_score(score: int) -> str:
    if score >= 70:
        return "CRITICAL - ransomware-like behaviour"
    if score >= 45:
        return "HIGH - strongly suspicious"
    if score >= 25:
        return "MEDIUM - suspicious indicators"
    if score >= 10:
        return "LOW - minor indicators"
    return "MINIMAL - no significant indicators"


# --------------------------------------------------------------------------
# Scanners
# --------------------------------------------------------------------------

def scan_apk(path: Path) -> tuple:
    """Statically scan an APK (zip) without executing anything."""
    findings: dict = {}
    notes = []
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError(f"Not a valid APK/ZIP file: {path.name}") from exc

    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_APK_ENTRIES:
            notes.append(
                f"APK has {len(infos)} entries; only the first "
                f"{MAX_APK_ENTRIES} were inspected."
            )
            infos = infos[:MAX_APK_ENTRIES]

        total_size = sum(info.file_size for info in infos)
        if total_size > MAX_APK_TOTAL_BYTES:
            notes.append(
                "APK uncompressed size exceeds the safety cap; large "
                "entries were skipped."
            )

        scanned_entries = 0
        for info in infos:
            name = info.filename
            lower = name.lower()
            interesting = (
                lower == "androidmanifest.xml"
                or lower.endswith(".dex")
                or lower == "resources.arsc"
                or lower.startswith("res/xml/")
                or (lower.startswith("assets/")
                    and Path(lower).suffix in TEXT_EXTENSIONS)
            )
            # Filenames themselves can carry indicators.
            merge_findings(findings, match_indicators(name, name))
            if not interesting or info.file_size > MAX_APK_ENTRY_BYTES:
                continue
            try:
                data = archive.read(info)
            except (RuntimeError, zipfile.BadZipFile, OSError):
                notes.append(f"Could not read APK entry: {name}")
                continue
            scanned_entries += 1
            text = extract_strings(data)
            if Path(lower).suffix in TEXT_EXTENSIONS:
                text += "\n" + data.decode("utf-8", errors="ignore")
            merge_findings(findings, match_indicators(text, name))

    notes.append(f"Inspected {scanned_entries} APK entr"
                 f"{'y' if scanned_entries == 1 else 'ies'} statically.")
    return findings, notes


def scan_folder(path: Path) -> tuple:
    findings: dict = {}
    notes = []
    encrypted_files = []
    ransom_notes = []
    scanned = 0

    for entry in sorted(path.rglob("*")):
        if scanned >= MAX_FOLDER_FILES:
            notes.append("Folder file cap reached; remaining files skipped.")
            break
        if not entry.is_file():
            continue
        lower_name = entry.name.lower()
        if entry.suffix.lower() in ENCRYPTED_EXTENSIONS:
            encrypted_files.append(str(entry))
        if any(hint in lower_name for hint in RANSOM_NOTE_HINTS):
            ransom_notes.append(str(entry))

        try:
            if entry.suffix.lower() == ".apk":
                apk_findings, _ = scan_apk(entry)
                merge_findings(findings, apk_findings)
                scanned += 1
            elif entry.suffix.lower() in TEXT_EXTENSIONS:
                merge_findings(
                    findings,
                    match_indicators(read_text(entry), str(entry)),
                )
                scanned += 1
        except (OSError, ValueError) as exc:
            notes.append(f"Skipped {entry}: {exc}")

    if encrypted_files:
        merge_findings(findings, match_indicators(
            " ".join(Path(item).suffix for item in encrypted_files),
            f"{len(encrypted_files)} file(s) with encrypted extensions",
        ))
        notes.append(
            f"Found {len(encrypted_files)} file(s) with "
            "encrypted-style extensions."
        )
    if ransom_notes:
        notes.append(
            f"Found {len(ransom_notes)} possible ransom-note file(s): "
            + ", ".join(ransom_notes[:5])
        )
        # A ransom note filename alone is evidence worth scoring.
        merge_findings(findings, {
            "ransom_demand": {
                "id": "ransom_demand",
                "category": "Ransom Demand",
                "title": "Possible ransom-note file present",
                "severity": "critical",
                "points": 22,
                "evidence": [Path(item).name for item in ransom_notes[:5]],
                "sources": ransom_notes[:5],
                "advice": "Do not pay. Disconnect the device and preserve "
                          "the note as evidence.",
            }
        })

    notes.append(f"Scanned {scanned} file(s) in the folder.")
    return findings, notes


def scan_paths(paths) -> dict:
    findings: dict = {}
    notes = []
    targets = []

    for raw in paths:
        path = Path(raw).expanduser()
        if not path.exists():
            raise ValueError(f"Path does not exist: {raw}")
        target = {"path": str(path), "type": "folder" if path.is_dir() else "file"}
        if path.is_file():
            target["size_bytes"] = path.stat().st_size
            target["sha256"] = sha256_of(path)
        targets.append(target)

        if path.is_dir():
            found, found_notes = scan_folder(path)
        elif path.suffix.lower() in {".apk", ".zip"}:
            found, found_notes = scan_apk(path)
        else:
            found = match_indicators(read_text(path), str(path))
            found_notes = []
        merge_findings(findings, found)
        notes.extend(found_notes)

    score, combos = score_findings(findings)
    ordered = sorted(
        findings.values(), key=lambda item: item["points"], reverse=True
    )
    return {
        "tool": TOOL_NAME,
        "version": VERSION,
        "developer": DEVELOPER,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "targets": targets,
        "risk_score": score,
        "verdict": verdict_for_score(score),
        "findings": ordered,
        "combination_bonuses": combos,
        "notes": notes,
        "recommendations": recommendations_for(score),
        "disclaimer": (
            "Static indicators only. A high score means ransomware-like "
            "behaviour was found; it is not proof on its own. Never run "
            "a suspicious APK to test it."
        ),
    }


def recommendations_for(score: int) -> list:
    if score >= 45:
        return [
            "Do NOT install or run this file.",
            "If it is already installed: turn on airplane mode, revoke "
            "device admin (Settings > Security > Device admin apps), "
            "then uninstall it. Use Safe Mode if uninstall is blocked.",
            "Do not pay any ransom demand.",
            "Restore files from a clean offline backup if available.",
            "Report the file to the store or platform where you found it.",
        ]
    if score >= 25:
        return [
            "Treat this file as suspicious and do not install it unless "
            "you fully trust the source.",
            "Check the permissions it requests, especially device admin, "
            "overlay and all-files access.",
            "Scan it with a reputable mobile antivirus before deciding.",
        ]
    return [
        "No strong ransomware indicators were found.",
        "Still install apps only from trusted sources and review "
        "permissions before granting them.",
    ]


# --------------------------------------------------------------------------
# Presentation
# --------------------------------------------------------------------------

class Colour:
    enabled = sys.stdout.isatty()

    @classmethod
    def wrap(cls, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if cls.enabled else text

    @classmethod
    def red(cls, text): return cls.wrap("91", text)

    @classmethod
    def cyan(cls, text): return cls.wrap("96", text)

    @classmethod
    def yellow(cls, text): return cls.wrap("93", text)

    @classmethod
    def green(cls, text): return cls.wrap("92", text)


ASCII_BANNER = r"""
 ___   _   ___ _  __
|   \ /_\ | _ \ |/ /
| |) / _ \|   / ' <
|___/_/ \_\_|_\_|\_\
  R A N S O M W A R E
 ___  ___ _____ ___ ___ _____ ___  ___
|   \| __|_   _| __/ __|_   _/ _ \| _ \
| |) | _|  | | | _| (__  | || (_) |   /
|___/|___| |_| |___\___| |_| \___/|_|_\
""".strip("\n")


def banner() -> str:
    line = Colour.red("+" + "=" * 40 + "+")
    rows = [
        Colour.red(ASCII_BANNER),
        line,
        Colour.red("|") + f"  Version   : v{VERSION:<25}" + Colour.red("|"),
        Colour.red("|") + f"  Developer : {DEVELOPER:<26}" + Colour.red("|"),
        Colour.red("|") + f"  Telegram  : {'t.me/Hunter_1B4H14':<26}" + Colour.red("|"),
        line,
    ]
    return "\n".join(rows)


def print_report(report: dict) -> None:
    print(banner())
    for target in report["targets"]:
        print(f"Target : {target['path']}")
        if "sha256" in target:
            print(f"SHA256 : {target['sha256']}")
    score = report["risk_score"]
    score_text = f"{score}/100"
    if score >= 45:
        score_text = Colour.red(score_text)
    elif score >= 25:
        score_text = Colour.yellow(score_text)
    else:
        score_text = Colour.green(score_text)
    print(f"Risk score : {score_text}")
    print(f"Verdict    : {report['verdict']}")
    print()

    if report["findings"]:
        print(Colour.cyan("Findings"))
        for item in report["findings"]:
            print(
                f"[{item['severity'].upper()}] {item['title']} "
                f"(+{item['points']})"
            )
            print(f"  Category : {item['category']}")
            print(f"  Evidence : {', '.join(item['evidence'])}")
            print(f"  Source   : {', '.join(item['sources'])}")
            print(f"  Advice   : {item['advice']}")
        print()
    else:
        print("No ransomware indicators found.\n")

    for combo in report["combination_bonuses"]:
        print(f"Combination: {combo['label']} (+{combo['bonus']})")
    if report["combination_bonuses"]:
        print()

    print(Colour.cyan("Recommendations"))
    for step in report["recommendations"]:
        print(f"- {step}")
    print()
    for note in report["notes"]:
        print(f"Note: {note}")
    print(f"\n{report['disclaimer']}")


def menu() -> int:
    while True:
        print(banner())
        print(Colour.red("+" + "-" * 40 + "+"))
        options = [
            ("01", "Scan an APK file"),
            ("02", "Scan a folder"),
            ("03", "Scan a source / text file"),
            ("04", "About this tool"),
            ("00", "Exit"),
        ]
        for number, label in options:
            print(
                Colour.red("|") + " " + Colour.yellow(number)
                + Colour.cyan(f"  {label:<35}") + Colour.red("|")
            )
        print(Colour.red("+" + "-" * 40 + "+"))
        try:
            choice = input("Select option: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0

        if choice in {"0", "00"}:
            print("Stay safe. Goodbye.")
            return 0
        if choice in {"1", "01", "2", "02", "3", "03"}:
            labels = {"1": "APK path", "01": "APK path",
                      "2": "Folder path", "02": "Folder path",
                      "3": "File path", "03": "File path"}
            try:
                target = input(f"{labels[choice]}: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            if not target:
                print("No path entered.\n")
                continue
            try:
                print_report(scan_paths([target]))
            except ValueError as exc:
                print(f"Error: {exc}")
            print()
        elif choice in {"4", "04"}:
            print(
                "\nStatic ransomware-indicator scanner for APK files, "
                "Android source code and folders. It never executes "
                "the file it scans and makes no network connections.\n"
            )
        else:
            print("Invalid option. Choose 01-04 or 00.\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} v{VERSION} - Developer: {DEVELOPER}"
    )
    parser.add_argument("paths", nargs="*",
                        help="APK file(s), source file(s) or folder(s)")
    parser.add_argument("--json", action="store_true",
                        help="Print the report as JSON")
    parser.add_argument("--output", metavar="FILE",
                        help="Save the JSON report to a file")
    parser.add_argument("--menu", action="store_true",
                        help="Open the interactive menu")
    args = parser.parse_args(argv)

    if args.menu or not args.paths:
        return menu()

    try:
        report = scan_paths(args.paths)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"JSON report saved to {args.output}")
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif not args.output:
        print_report(report)

    return 2 if report["risk_score"] >= 45 else 0


if __name__ == "__main__":
    raise SystemExit(main())
