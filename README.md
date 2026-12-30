<p align="center">
  <img src="banner.jpg" alt="DARK RANSOMWARE DETECTOR banner" width="100%">
</p>

<p align="center">
  <img src="logo.jpg" alt="DARK IBRAHIM logo" width="180">
</p>

<h1 align="center">DARK RANSOMWARE DETECTOR v3.0.2</h1>

<p align="center">
  <strong>Developer: DARK IBRAHIM</strong><br>
  Cyber Security Expert &amp; Bug Hunter<br>
  GitHub: https://github.com/darkibrahim193-tech<br>
  Repository: https://github.com/darkibrahim193-tech/dark-ransomware-detector<br>
  Website: https://darkibrahim193-tech.github.io/<br>
  Telegram: https://t.me/Hunter_1B4H14
</p>

A defensive static-analysis tool that inspects APK files, Android source
code and folders for ransomware-like indicators and produces a risk
score (0-100) with evidence and safety recommendations.

**It never executes the file it scans, never modifies it, and makes no
network connections.**

## What it detects

- **Device-admin abuse** - device-admin receivers, device locking and
  password-reset capability
- **File encryption** - cipher usage (including Python AES-GCM with
  RSA/OAEP key wrapping), encrypted-file extensions such as `.locked`,
  rename-to-extension marking, and deleting original files
- **Mass file targeting** - access to DCIM, Downloads and Documents,
  recursive folder walks (`rglob`, `os.walk`)
- **Ransom demands** - payment instructions, Bitcoin wallet references,
  `RANSOM_NOTE` files and decryption-ID markers
- **Persistence and evasion** - boot receivers, screen overlays,
  battery-optimisation exemptions, hidden icons, hardcoded endpoints
- **Suspicious permissions** - broad all-files storage access
- **Dangerous combinations** - for example encryption code together
  with a ransom demand scores extra

## Requirements

- Python 3.9 or newer
- No third-party packages (standard library only)

## Run the interactive menu

```bash
python main.py
```

## Scan an APK file

```bash
python main.py suspicious.apk
```

## Scan a folder

```bash
python main.py /path/to/folder
```

## Scan Android source files

```bash
python main.py AndroidManifest.xml MainActivity.java
```

## Save a JSON report

```bash
python main.py suspicious.apk --output report.json
```

Exit codes: `0` = low/minimal/medium risk, `2` = high or critical risk,
`1` = error. This makes the tool usable in scripts and CI checks.

## Run the tests

15 automated tests cover ransomware-like and benign APKs, source-code
scanning (including Python hybrid-encryption indicators),
ransom-note folders, JSON output and the interactive menu.

```bash
python -m unittest discover -s tests -v
```

## How scoring works

Each indicator carries points based on how strongly it is associated
with ransomware. Encryption code alone scores low, because legitimate
apps encrypt data too. The score rises sharply when encryption appears
together with device admin, device locking, mass file access, deletion
of originals, or a ransom demand.

| Score | Verdict |
|---|---|
| 70-100 | CRITICAL - ransomware-like behaviour |
| 45-69 | HIGH - strongly suspicious |
| 25-44 | MEDIUM - suspicious indicators |
| 10-24 | LOW - minor indicators |
| 0-9 | MINIMAL - no significant indicators |

## Safety limits

- APK entries are read in memory only, with entry-count and size caps
  to resist zip bombs. Nothing is extracted to disk.
- Folder scans are capped and read-only.
- Static indicators are evidence, not proof. A high score means
  "do not install this and investigate", and a low score is not a
  guarantee that a file is safe.

## Disclaimer

This tool is strictly for educational purposes and authorized
defensive security testing only. DARK IBRAHIM is not responsible for
any misuse.
