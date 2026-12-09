# DLLGuard

A lightweight Windows endpoint auditing tool. It inspects the DLLs loaded by running processes, checks **where each file lives** and **who signed it**, and gives every file a heuristic risk score. The goal is to help a defender spot DLL hijacking, DLL side-loading and untrusted module loads.

> **Read this first.** A `HIGH` or `MEDIUM` score means a file matched the scoring rules. It is **not** proof of malware. Many legitimate programs (browsers, Electron apps, game utilities, vendor update tools) keep unsigned or third-party DLLs in user-writable folders such as `AppData` and `ProgramData`. DLLGuard is a triage aid, not a verdict.

DLLGuard is **read-only**. It never modifies, deletes or injects anything. Use it only on machines you own or are authorised to audit.

---

## Contents

1. [What it does](#what-it-does)
2. [Quick start](#quick-start)
3. [How a scan works](#how-a-scan-works)
4. [Scoring rules](#scoring-rules)
5. [The interactive menu](#the-interactive-menu)
6. [CSV output](#csv-output)
7. [Demo: catching a test DLL](#demo-catching-a-test-dll)
8. [Results](#results)
9. [What I learned while building it](#what-i-learned-while-building-it)
10. [Limitations](#limitations)
11. [Future work](#future-work)
12. [Project structure](#project-structure)
13. [Ethics and privacy](#ethics-and-privacy)

---

## What it does

- Lists the `.dll` and `.drv` modules loaded by **all running processes**, by **one program name**, or by **one PID**.
- Classifies each file's folder: Windows system folder, installed-program folder, user-writable folder, or other.
- Verifies the **Authenticode signature** of each file through Windows PowerShell and reads the **publisher** from the certificate.
- Compares the DLL's publisher with the publisher of the program that loaded it.
- Applies a **trust rule** that lowers the score of validly signed files from Microsoft or from the vendor whose name appears in the folder path.
- Gives each file a score and a label: `HIGH`, `MEDIUM`, `LOW` or `OK`.
- Reports **one line per file** with the number of processes that loaded it, instead of repeating the same DLL for every process.
- Lets you filter by level, change the sort order, and export to CSV.

## Quick start

**Requirements**

- Windows 10 or 11 (it relies on Windows APIs and Windows PowerShell)
- Python 3 (developed and tested with Python 3.13)
- Python packages: `psutil`, `colorama`

```
py -m pip install -r requirements.txt
```

**Run it** from a normal PowerShell window. Running **as administrator** lets it read more processes.

```
py src\dllguard.py                  scan every running process
py src\dllguard.py notepad.exe      scan every copy of one program
py src\dllguard.py 11852            scan one process by its PID
py src\dllguard.py --help           show usage
```

Process names are not case-sensitive. The program must be running when you scan it.

## How a scan works

```
find processes  ->  read loaded modules  ->  keep .dll / .drv files
      ->  classify the folder  ->  check signatures (one file at a time, cached)
      ->  score  ->  apply trust rule  ->  group by file  ->  show / export
```

1. **Find processes.** For a full scan it takes every running process except PID 0 (System Idle) and PID 4 (the kernel), which have no user-mode DLL list. For a name or PID it takes only those.
2. **Read modules.** It uses `psutil`'s memory maps, which return *every* file mapped into memory (fonts, language files and so on), so it keeps only `.dll` and `.drv` paths.
3. **Skip what cannot be read.** Protected processes (for example `lsass.exe`) and processes that close during the scan are skipped and counted in the summary.
4. **Classify the folder** of each file (see [Scoring rules](#scoring-rules)).
5. **Check signatures.** Files outside the Windows and Program Files folders are checked first. Each check asks Windows PowerShell (`Get-AuthenticodeSignature`) about **one file**, with a 30-second timeout, and the result is cached so a file shared by many processes is checked once. This also handles catalog-signed Windows files, which do not carry a signature inside the file.
6. **Score** each file, then **group** identical files across processes.
7. **Show or export** the results through the menu.

Files in Windows and Program Files folders are not checked at first, to keep scans fast. Menu options 2 and 4 include them on request.

## Scoring rules

### Folder tiers

| Tier | Folders | Why |
|---|---|---|
| System | `C:\Windows\System32`, `SysWOW64`, `WinSxS`, `assembly` | A normal user cannot write here by default |
| Protected | `C:\Program Files`, `Program Files (x86)`, `WindowsApps` | Installed programs, also protected by default |
| User-writable | paths containing `\AppData\`, `\Temp\`, `\Downloads\`, `\Desktop\`, `\ProgramData\`, `\Users\Public\` | Any user, or a dropped file, can put a DLL here |
| Other | everything else | Not in a known tier |

The user-writable check runs **before** the Program Files check, so a path that merely looks official is not trusted by accident. The tiers are based on **lists of folders that are normally writable**. DLLGuard does not read real folder permissions.

### Points

| Signal | Points |
|---|---|
| File is in a user-writable folder | +1 |
| File is outside the loading program's own folder | +1 |
| Signature is not `Valid` (missing, invalid, or unreadable) | +3 |
| Signature is valid but the publisher differs from the program's publisher | +1 |
| **Trust rule** (see below) | -2 |

Files in the System and Protected tiers are only scored on their signature (an unsigned or invalid file scores 3).

### Labels

| Score | Label | Flagged? |
|---|---|---|
| 4 or more | `HIGH` | yes |
| 2 to 3 | `MEDIUM` | yes |
| 1 | `LOW` | no |
| 0 | `OK` | no |

**Flagged means `MEDIUM` or `HIGH`.** The weights are my own design choices, not a published formula. They are easy to change at the top of `dllguard.py`.

### The trust rule

A file loses 2 points when its signature is `Valid` and **either**:

- it is signed by **Microsoft** (any certificate name starting with "Microsoft"), **or**
- the **vendor name from the certificate appears in the file's folder path** (for example a Kaspersky-signed file under `...\Kaspersky Lab\...`).

Safeguards:

- **Unsigned or invalid files never get trust.**
- **No trust in `Temp`, `Downloads`, `Desktop` or `Users\Public`**, because that is where dropped files usually land. A genuine Microsoft DLL in `Temp` stays flagged.

The scan summary prints the effect on the same data:

```
Trust rule: flagged files went from 197 to 24 (173 fewer), out of 324 unique files.
```

The CSV keeps both numbers (`score_without_trust` and `score`), so the effect of the rule can be checked file by file.

**Trade-off:** attackers can reuse genuine signed vendor files (a known side-loading trick). The trust rule would lower the score of such a file. It reduces noise at the cost of some sensitivity.

## The interactive menu

After a scan, DLLGuard prints a summary and then a menu:

```
What do you want to do next?
  1  Show results (current view)
  2  Show results, including Windows and Program Files (slow the first time)
  3  Save a CSV of the current view
  4  Save a CSV that also includes Windows and Program Files
  5  Change the view (levels, order, grouping)
  6  Quit
Current view: HIGH, MEDIUM; highest first; one line per file
```

**Option 5 asks three questions** (press Enter to keep the current setting):

| Question | Choices |
|---|---|
| Which levels? | 1 HIGH and MEDIUM (flagged), 2 HIGH only, 3 all levels, 4 LOW and OK only |
| Which order? | 1 highest risk first, 2 lowest risk first |
| Same file in several programs? | 1 show it once with a process count, 2 show it for every program |

The view applies to the screen **and** to the CSV files.

**Example result**

```
[MEDIUM] score 3  (seen in 8 processes)
      c:\programdata\a-volute\a-volute.nahimic\modules\scheduled\x64\audiodevprops2.dll
      signer: SteelSeries France SASU (Valid)
      reasons: user-writable location; outside app folder; signer differs from process publisher
      loaded by: Code.exe; explorer.exe; powershell.exe; and 5 more
```

Option 2 includes the Windows folders, so it also scores unsigned files there. Windows generates some of these itself (for example the .NET native images under `C:\Windows\assembly`), so unsigned files in that view are expected and are not findings by themselves.

## CSV output

Files are named `dllguard_<process or all_processes>_findings.csv` (option 3) and `..._everything.csv` (option 4), saved in the folder you ran the program from. They open in Excel (UTF-8 with a header row).

| Column | Meaning |
|---|---|
| `module` | Full path of the DLL (lower case) |
| `location` | Folder tier (system, protected, user-writable, other) |
| `flagged` | `yes` if the score is 2 or more |
| `score`, `risk` | Final score and label, after the trust rule |
| `score_without_trust` | Score before the trust rule |
| `signature` | `Valid`, `NotSigned`, `Error` and so on |
| `signer` | Publisher name from the certificate |
| `reasons` | Which rules added or removed points |
| `seen_in_processes`, `processes` | How many programs loaded it, and which |

Close the CSV in Excel before saving again, or Windows will refuse to overwrite it.

## Demo: catching a test DLL

`Demo/` contains two small C files:

- `harmless.c`: a DLL that only writes one line to `demo_dll_loaded.txt` when it is loaded.
- `testapp.c`: a program that loads that DLL from your `%TEMP%` folder and waits.

The DLL has no network code, no persistence and no hiding behaviour. **Build and run it only in a disposable VM.**

```
gcc -shared -o harmless.dll harmless.c
gcc -o testapp.exe testapp.c
copy harmless.dll %TEMP%
testapp.exe                       (leave it waiting at "Press Enter")
```

In a second terminal:

```
py src\dllguard.py testapp.exe
```

Expected result: the DLL is the only `HIGH` finding. It is unsigned (+3), in a user-writable folder (+1) and outside the program's folder (+1), so it scores 5.

```
[HIGH] score 5  (seen in 1 process)
      c:\users\<user>\appdata\local\temp\harmless.dll
      signer: none (NotSigned)
      reasons: user-writable location; outside app folder; signature NotSigned
      loaded by: testapp.exe
```

This is a **test of the scoring**, not a real attack. The test app loads the DLL on purpose, so it is not a true search-order hijack.

## Results

All numbers come from the author's own scans. They change with whatever is running, so treat them as examples, not benchmarks. "Flagged" means `MEDIUM` or `HIGH`, counted as unique files.

**Trust rule, current version**

| Machine | Processes scanned | Skipped | Unique files outside Windows/Program Files | Flagged before trust rule | Flagged after |
|---|---|---|---|---|---|
| Home PC | 132 | 121 | 324 | 197 | 24 (HIGH 2, MEDIUM 22) |
| College PC | 101 | 163 | 120 | 13 | 1 (HIGH 0, MEDIUM 1) |

The home PC has a lot of vendor software (audio, GPU, laptop utilities, antivirus), which loads many DLLs into other programs. The college PC has far less. About half of the processes could not be read on both machines, so neither number covers the whole system.

**Design iterations (earlier versions)**

| Version | Result on Notepad |
|---|---|
| Naive rule: "outside System32" | 29 of 148 modules flagged, all legitimate |
| Tiered rule: "who can write to this folder" | 1 of 146 flagged: a validly signed vendor audio DLL |

**Demo in a clean Windows VM (earlier version):** the unsigned test DLL was the only `HIGH` finding across 80 processes and 5,274 module loads.

## What I learned while building it

- **Location alone is a weak signal.** Many legitimate programs install under `AppData` (VS Code, Edge's component updates). A rule based only on folder gave far too many false alarms.
- **A valid signature is not proof of safety.** Antivirus, audio and laptop-vendor software load signed third-party DLLs into other programs. Structurally this looks like DLL injection. Only the publisher and the context separate the two.
- **Publisher matching is only partly solved.** Microsoft files carry several certificate names, so Microsoft is treated as one publisher. Other vendors with several names can still look like a different publisher.
- **Windows creates some unsigned files itself,** such as the .NET native images, so unsigned does not mean untrusted.
- **A failed optimisation.** I tried checking 50 files per PowerShell call to speed things up. In a full scan every file came back as `Error`, and because an unreadable signature scores like an unsigned one, everything became `HIGH`. A diagnostic run showed PowerShell returning each file path as an object instead of plain text, which is a likely reason the results could not be matched back to files. I did not confirm the fix, so I went back to one file per call, which gave correct results. The summary now prints a warning when any file has signature status `Error`.

## Limitations

- **Snapshot only.** It sees what is loaded at the moment of the scan. It is not a real-time monitor.
- **Code with no file behind it is invisible.** Reflective loading and manual mapping do not appear as loaded files. Real EDR products use kernel callbacks and event tracing for that.
- **Protected processes cannot be read,** even as administrator in many cases. Skipped processes are counted, not scanned.
- **Folder rules are lists, not real permissions.** DLLGuard does not read folder ACLs.
- **A valid signature is trusted too easily by the trust rule** when the file is a genuine signed vendor file that an attacker reuses.
- **Publisher matching** only normalises Microsoft.
- **The weights are heuristics** that I chose. They have not been tuned on a large labelled data set.
- **Speed.** One PowerShell call per file is reliable but slow: a full scan can take several minutes.
- **Windows PowerShell behaviour** (for example how it reports paths) can differ between versions.

## Future work

- Fix and re-test batched signature checks, or run several single-file checks in parallel.
- Read real folder permissions instead of using a list of folders.
- Detect executable memory regions that have no file behind them.
- Save a baseline scan and report only what changed.
- Normalise publisher names for more vendors than Microsoft.
- Add real-time monitoring through Windows event tracing.
- Add a small GUI.

## Project structure

```
DLL_Guard/
├── src/
│   └── dllguard.py        # scanner and interactive menu
├── Demo/
│   ├── testapp.c          # test program that loads the DLL from %TEMP%
│   └── harmless.c         # harmless unsigned test DLL
├── Docs/                  # screenshots and notes
├── requirements.txt       # psutil, colorama
└── README.md
```

## Ethics and privacy

- Defensive tool. It only reads information and never changes the system.
- The demo DLL only writes one line to a text file. Build and run it only in an isolated virtual machine.
- Scan only machines you own or have permission to audit.
- **CSV files and screenshots contain your folder names, user name and installed software.** Check them before sharing or committing them.

Related ideas: MITRE ATT&CK T1574 (Hijack Execution Flow, including DLL search order hijacking and DLL side-loading) and T1055 (Process Injection). DLLGuard flags conditions that can go with these techniques. It does not detect the techniques themselves.

## About

Built as a final-year B.Sc. Information Technology project. An AI assistant was used for guidance, code review and debugging. All testing and scans were run by the author.
