# Day 04 – Sysmon & Windows Events: Reading the Process Story

**Focus:** Sysmon Event ID 1 fields, parent → child process analysis, persistence and discovery detection, false-positive triage
**Tools:** Sysmon 15.22 (SwiftOnSecurity config), Wazuh 4.14.9, Windows Event Viewer, `reg`, `cmd`
**Lab:** my own isolated lab ([Virtual-Cybersecurity-Lab](https://github.com/EstherNgeno/Virtual-Cybersecurity-Lab)). All activity generated on lab-owned VMs only
**MITRE ATT&CK:** T1033 · T1016 · T1087.001 · T1547.001 · (demo: T1566.001 · T1204.002 · T1059.001)

---

## 1. What I learned

### Why Sysmon?
Default Windows logs record logons well but say little about what programs do. **Sysmon**, a free Microsoft Sysinternals tool you install, adds detailed records of process creation, network connections, file and registry changes and DNS queries.

### Key fields of a Sysmon Event ID 1 (process create)
| Field | Question it answers |
|---|---|
| `UtcTime` | When? (UTC, so convert before comparing to local times) |
| `Image` | What ran? (full path) |
| `CommandLine` | With what arguments? |
| `User` | As whom? |
| `ParentImage` | What started it? |
| `Hashes` | File fingerprint (look it up on VirusTotal) |
| `IntegrityLevel` | Privilege: Medium = user, High = admin, System = OS |

### Normal parent → child relationships
| Process | Normal parent | Red flag |
|---|---|---|
| `svchost.exe` | `services.exe` | Any other parent, or outside `System32` |
| `services.exe` | `wininit.exe` | More than one instance |
| `lsass.exe` | `wininit.exe` | Multiple instances, or its memory being read |
| `explorer.exe` | `userinit.exe` | Unusual path |
| `cmd.exe` / `powershell.exe` | `explorer.exe` | Started by Word, Excel, Outlook or a browser (phishing) |

**Other red flags:** lookalike names (`scvhost.exe`), the wrong folder (`AppData\Local\Temp\svchost.exe`), suspicious PowerShell (`-enc`, `-nop -w hidden`, `IEX`, `DownloadString`).

### Persistence locations
| Technique | Where | Evidence | ATT&CK |
|---|---|---|---|
| Registry Run key | `HKCU\...\CurrentVersion\Run` | Sysmon 13 | T1547.001 |
| Startup folder | `...\Start Menu\Programs\Startup\` | Sysmon 11 | T1547.001 |
| New service | System log | 7045 | T1543.003 |
| Scheduled task | Security log | 4698 | T1053.005 |

### More Windows Security events
| ID | Meaning |
|---|---|
| 4688 | Process created (needs auditing enabled) |
| 4720 | User account created |
| 4732 | User added to a security group |
| 4698 | Scheduled task created |
| **1102** | **Security log cleared**: an attacker covering their tracks |
| 7045 | Service installed (System log) |

---

## 2. Demonstration: reading a malicious Event ID 1 (simulated)
```
Image:             C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine:       powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi...
User:              ACME\p.kamau
IntegrityLevel:    Medium
ParentImage:       C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE
ParentCommandLine: "WINWORD.EXE" /n "C:\Users\p.kamau\Downloads\Payment_Advice.docm"
```
- Word should never start PowerShell; the `.docm` in Downloads points to a phishing attachment.
- `-nop -w hidden -enc` means hidden, encoded execution; it decodes to `IEX (New-Object Net.WebClient)...`, a download-and-run.
- Medium integrity means no admin rights yet.
- **Verdict:** true positive, phishing → macro → PowerShell (T1566.001 → T1204.002 → T1059.001). Isolate the host.

---

## 3. Lab work

### Part A: triage of a real alert, rule 61618 "Sysmon - Suspicious Process - svchost.exe" (level 12)
Dashboard search: `agent.name:WIN-TGT and rule.id:61618`

| Field | Value |
|---|---|
| `image` | `C:\Windows\System32\svchost.exe` |
| `parentImage` | *(blank)* |
| `commandLine` | `C:\WINDOWS\system32\svchost.exe -k wsappx -p` |
| `user` | `NT AUTHORITY\SYSTEM` |
| `integrityLevel` | System |
| `UtcTime` | 2026-11-28 11:36:38.877 UTC (= 14:36:38 local, UTC+3) |

Verdict and evidence: see Q4 below.

### Part B: generated and hunted three behaviours on WIN-TGT
| # | Action | Command |
|---|---|---|
| B1 | Discovery | `whoami /all`, `ipconfig /all`, `net user` |
| B2 | Persistence: Run key | `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LabTest /t REG_SZ /d "C:\Windows\System32\notepad.exe" /f` |
| B3 | Persistence: Startup folder | `echo lab-test > "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\lab-test.bat"` |

### Part C: clean-up and baseline check
- Removed the Run key value and the Startup file.
- `reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run` → only **OneDrive** remains (`OneDrive.exe` in the user's `AppData\Local\Microsoft\OneDrive` folder, started with `/background`). This is legitimate and present by default: an example of **baselining**, knowing what's normal so new entries stand out.

---

## 4. Investigation questions: model answers

**Q1. The svchost alert values**
See the Part A table: image `C:\Windows\System32\svchost.exe`, parentImage blank, commandLine `svchost.exe -k wsappx -p`, user `NT AUTHORITY\SYSTEM`, integrity System, time 2026-11-28 11:36:38 UTC.

**Q2. Is the parent normal? What does rule 61618 consider suspicious?**
No parent was recorded (blank). Rule 61618 fires whenever `svchost.exe`'s parent is **not `services.exe`**, and a blank parent is not `services.exe`, so it fired. Every other field is normal: the genuine System32 path, a legitimate service group (`-k wsappx`, Store app services), the SYSTEM account and System integrity.

**Q3. Alert time vs WIN-TGT boot time**
`UtcTime` 11:36:38 UTC = **14:36:38 local (UTC+3)**, the moment WIN-TGT was started. Always convert to one time zone before comparing timestamps.

**Q4. Verdict**
**False positive**: the rule fired on harmless activity.
Evidence: ① genuine `System32\svchost.exe`; ② legitimate `-k wsappx -p` service group; ③ SYSTEM account, System integrity; ④ occurred exactly at boot; ⑤ the parent was blank because Sysmon didn't record it at boot, which the rule's "not services.exe" logic matches.
**Recommendation:** a narrow level-0 exception rule under 61618, in the style of the Phase 5 noise rules (100200–100207), matching **all** of: image exactly `C:\Windows\System32\svchost.exe`, parentImage empty, user SYSTEM, command line starting `-k`. A fake svchost (wrong path, wrong user, or a real but wrong parent) would still alert.

**Q5. B1: parent of `whoami.exe`, and did discovery alert?**
ParentImage = `C:\Windows\System32\cmd.exe` (the Command Prompt I opened). `net user` raised rule **92031**, level **3**, *"Discovery activity executed"*.

**Q6. B2: Run key**
**Sysmon Event ID 13** (registry value set).
TargetObject: `HKU\<user-SID>\Software\Microsoft\Windows\CurrentVersion\Run\LabTest` (Sysmon writes `HKCU` as `HKU\<SID>`).
Details: `C:\Windows\System32\notepad.exe`.
Dashboard: a level-6 alert (rule 92302) appeared in the same window. Confirm it's this event by checking that its `targetObject` ends in `\Run\LabTest`, not by time alone.

**Q7. B3: Startup file**
**Sysmon Event ID 11** (file created), TargetFilename `C:\Users\labadmin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\lab-test.bat`. Any alert must be matched by its `targetFilename`. An alert reading *"Executable dropped in Windows root folder"* describes a different file.

**Q8. ATT&CK mapping**
| Action | Technique |
|---|---|
| `whoami /all` | T1033 System Owner/User Discovery |
| `ipconfig /all` | T1016 System Network Configuration Discovery |
| `net user` | T1087.001 Account Discovery: Local Account |
| Run key | T1547.001 Boot or Logon Autostart: Registry Run Keys / Startup Folder |
| Startup folder file | T1547.001 (same technique) |

**Q9. B1 + B2 + B3 within 2 minutes on an employee's laptop**
**Conclusion:** someone controls this laptop. They are exploring it (discovery) and setting up two forms of persistence to survive a reboot. The speed and use of `cmd.exe` suggest a hands-on attacker or a malware script. There is no evidence yet of lateral movement or data theft.
**Severity: High.** Confirmed compromise with persistence; no confirmed spread or data loss.
**Next steps:**
1. Isolate the **host** from the network.
2. Find what started `cmd.exe` (its parent) to identify initial access.
3. **Disable** the user's account and reset the password. Do not delete it, since deletion destroys evidence.
4. Preserve evidence (memory and disk) before cleaning up.
5. Scope: search other hosts for the same commands, Run key name and file.
6. Remove the persistence after evidence is collected.
7. Escalate to Tier 2.

---

## 5. Quiz: model answers
1. **Normal parent of `svchost.exe`:** `services.exe`.
2. **Suspicious signs in an Event ID 1:** a lookalike name (`scvhost.exe`), the wrong folder (e.g. `AppData\Local\Temp`), suspicious PowerShell options (`-enc`, `-nop -w hidden`, `IEX`), or an Office application as the parent of `cmd`/`powershell`.
3. **Security log cleared:** Event **1102**. It is serious because attackers clear logs to hide what they did, and it destroys the evidence an investigation depends on.
4. **Sysmon 13 vs 11:** 13 = registry value set; 11 = file created.
5. **Interview: "What is Sysmon, and why deploy it when Windows already has event logs?"**
   > Sysmon is a free Microsoft Sysinternals tool that you install on Windows endpoints. The default Windows logs are good for logons, but they record very little about what programs actually do. Sysmon adds detailed records of process creation with full command lines and parent processes, network connections, file creation, registry changes and DNS queries. That gives a SOC the detail it needs to detect things like a Word document launching PowerShell, or malware adding a Run key for persistence.

---

## 6. Additional exercise: WS-HR-05 triage note (simulated)
> At 14:02 UTC, an HR user on workstation WS-HR-05 (10.0.3.18) opened the macro-enabled Excel attachment `Invoice_Nov.xlsm`. The host then resolved `secure-adobe-update[.]top` and began beaconing every 30 seconds to 91.215.85.12 on port 8443, consistent with malware command-and-control (T1071 / T1571). No scanning, lateral movement or data transfer has been observed, but the attacker has a working foothold and could run commands, access HR data or move to other hosts. Severity: **High** (confirmed compromise, no confirmed data loss yet). Recommended actions: isolate WS-HR-05, block the domain and IP, search for other hosts contacting them, find and remove the phishing email from all inboxes, reset the user's credentials, preserve evidence, and escalate to Tier 2.

**Severity consistency:** WS-HR-03 (Day 2) was **Critical** because data was stolen. WS-HR-05 is **High** because the compromise is confirmed but there is no damage yet.

---

## 7. Mistakes I made and what I learned from them

| Mistake | Lesson |
|---|---|
| Reported a service `Start` registry change and an unrelated file alert as my own events | **Match by fields, not by time.** Confirm the TargetObject or TargetFilename matches the action |
| Called the svchost false positive a "detection gap" | A detection gap means *no alert fired*. A false positive means an alert fired on harmless activity |
| Mapped the Startup folder file to T1570 (Lateral Tool Transfer) | Startup folder and Run keys are both **T1547.001** |
| "Isolate the account", "delete the user" | Isolate **hosts**; **disable** accounts (never delete, since that destroys evidence) |
| Said "the network is under attack" for a single-host event | Keep conclusions within the evidence |
| Rated WS-HR-05 Critical while noting "no further activity" | Severity must be consistent: confirmed damage = Critical, compromise without damage = High |
| Called Sysmon "built into Windows" | It's a Sysinternals tool you install |

---

## 8. Results
| Section | Score |
|---|---|
| Investigation | 51 / 90 |
| Quiz | 4.5 / 5 |
| WS-HR-05 triage note | 7 / 10 |

**Skills practised:** Sysmon process analysis · parent–child relationship analysis · false-positive triage and tuning recommendations · persistence and discovery detection · ATT&CK mapping · time zone normalisation · baselining · SOC reporting
