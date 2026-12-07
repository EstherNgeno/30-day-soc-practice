# Day 07 – Attack, Then Investigate: Purple-Team Replay of Phase 10

**Focus:** the alert investigation workflow, pivoting, troubleshooting a "missing" alert, UTC timelines, correlating alerts into one incident, incident notes
**Tools:** Kali (Nmap, netcat), WIN-TGT (PowerShell, Event Viewer, Sysmon), Wazuh 4.14 dashboard (Threat Hunting)
**Lab:** isolated `soc-lab` network 10.10.10.0/24. Kali 10.10.10.50 (attacker), WIN-TGT 10.10.10.20 (target), WAZUH-SRV 10.10.10.10 (SIEM)
**Based on:** [Phase 10 attack simulations](https://github.com/EstherNgeno/Virtual-Cybersecurity-Lab/blob/main/setup/10-attack-simulations.md)
**MITRE ATT&CK:** T1046 Network Service Discovery · T1571 Non-Standard Port · T1059.001 PowerShell · T1562.001 Disable or Modify Tools · T1557.001 LLMNR/NBT-NS Poisoning

---

## 1. What I learned

### The alert investigation workflow
| Step | Question | Example |
|---|---|---|
| **1. Triage** | What fired, when, where, and how bad? | Rule ID, level, agent, time |
| **2. Pivot** | What else is connected? | Search the same IP, process, user or host ±15 min |
| **3. Scope** | How far does it go? | One host or many? Did it succeed? |
| **4. Timeline** | In what order? | Every related event in time order, in UTC |
| **5. Verdict** | TP / FP / benign TP? Escalate? | Backed by evidence |

### Pivoting
Use a value from one alert as a search to find related events:
| Field | Query |
|---|---|
| Source IP | `data.win.eventdata.sourceAddress:10.10.10.50` |
| Agent + severity | `agent.name:WIN-TGT and rule.level >= 10` |
| Rule | `rule.id:100501` |
| One exact process | `data.win.eventdata.processGuid:"{...}"` |
| Agent status | `agent.name:WIN-TGT and rule.id:(503 or 504 or 506)` |

**ProcessGuid** links every Sysmon event about one process (Event 1 start, Event 3 network, Event 11 file). It's more precise than searching on the process name.
Dashboard trick: click a field name in the left-hand list to see its **top 5 values**.

### Time zones
Kali `date -u` = **UTC**. The Wazuh dashboard and WIN-TGT show **local time (UTC+3)**. Convert **everything** to UTC before building a timeline, and record where each time came from.
Windows PowerShell 5.1 has no `Get-Date -AsUTC`. Use `(Get-Date).ToUniversalTime()`.

### "No alert" ≠ "the SIEM missed it"
Check the chain link by link before reporting a gap:
```
Firewall drops packet → Windows writes 5152 → agent forwards it → 100500 ×12 in 20 s → 100501
```
| Check | Command / place |
|---|---|
| Audit on? | `auditpol /get /subcategory:"Filtering Platform Packet Drop"` |
| Events written? | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=5152;StartTime=(Get-Date).AddHours(-3)} \| Measure-Object` |
| Agent filtering? | `Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.conf" -Pattern "5152"` |
| Agent alive? | `Get-Service WazuhSvc` + dashboard Agents |
| Rules fired? | `rule.id:100500`, `rule.id:100501` with the right time range and no level filter |

---

## 2. Lab: attacks run
| # | Attack | Command |
|---|---|---|
| 1 | Port scan (Kali) | `sudo nmap -sS -T4 10.10.10.20` → 1000 filtered ports, 30.41 s |
| 2 | C2 beacon | Kali `nc -lvnp 4444`; WIN-TGT `Test-NetConnection 10.10.10.50 -Port 4444` |
| 3 | Sensor kill (WIN-TGT, admin) | `taskkill /F /IM wazuh-agent.exe` → `Start-Sleep 30` → `Start-Service WazuhSvc` |

### Troubleshooting the "missing" scan alert
At first, the scan seemed to raise no alert. I checked each link:

| Link | Evidence | Result |
|---|---|---|
| Firewall drops | Nmap: 1000 filtered ports | ✅ |
| Audit policy | `auditpol` = Success and Failure | ✅ |
| 5152 written for **today's** scan | **2001** events in 3 h; newest 13:46:59 local = **10:46:59 UTC** (≈1000 ports × 2 probes, since Nmap retries filtered ports) | ✅ |
| Agent filter | `ossec.conf` has no `EventID != 5152` | ✅ |
| Agent | `WazuhSvc` Running, dashboard Active | ✅ |
| Rules | **100500 = 1834 hits, 100501 = 166 hits** | ✅ |

**Verdict:** no collection gap and no detection gap. The pipeline worked; my first **search** was wrong (time range, time zone or level filter). **Prove your own search before reporting that the SIEM missed something.**

---

## 3. Revision questions and answers (Day 6 misses)
| Question | Answer |
|---|---|
| Level 10 vs 12? | 10 = **high**, 12+ = **critical** |
| An exception exists, but the alert still fires. Meaning? | **At least one field differs** from the excepted pattern: either the exception has a mistake (escaping, anchors, a missing ` -p`), or it's a **different event** that must be triaged as a possible true positive. *Never* assume "false positive" |
| What does 60204 use instead of `if_sid`? | `if_matched_group authentication_failed`, with frequency `$MS_FREQ` (8) within 240 s |
| One backslash in my rules file? | `\\\\` |

---

## 4. Investigation questions and answers

### Alert 1: the scan
**Q1. Rule ID, level, counts, and why the counts differ**
**100500** (level 5) fired **1834** times and **100501** (level 10, T1046) fired **166** times.
- **1834 + 166 = 2000** ≈ the 2001 drops on WIN-TGT. Each event became **one** alert, never both.
- Every 5152 matches 100500. When the **12th** one from the same IP arrives within 20 s, that event is assigned to **100501** instead (the deeper rule wins), and the counter starts again.
- **2000 ÷ 12 ≈ 166** = the number of 100501s.
- One scan = 166 high alerts, which is alert fatigue and a future tuning job.

**Q2. Pivot on the source IP: ports probed, other agents**
`data.win.eventdata.sourceAddress:10.10.10.50` → field `data.win.eventdata.destPort`: **9200, 2004, 668** (and many more).
Only **WIN-TGT** reported it. It's the only Windows agent forwarding these events, so: *"no other hosts have this visibility, so other targets cannot be ruled out."*

**Q3. Scan duration**
Measure from **my own evidence**, the oldest and newest 5152/100500 events: about **10:46:29 → 10:46:59 UTC (≈30 s)**. That matches Nmap's 30.41 s, but analysts don't get the attacker's terminal output.

### Alert 2: the beacon
**Q4. Rule, level, ATT&CK, process, user**
Rule **100510**, level **12**, **T1571** (non-standard port 4444) + **T1059.001** (PowerShell). Process `powershell.exe`, user **labadmin**, destination **10.10.10.50:4444**.

**Q5. Pivot to Sysmon Event 1 (via ProcessGuid)**
CommandLine: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (the `\\\\` on the dashboard is just JSON display). ParentImage: `C:\Windows\explorer.exe`, meaning a user opened PowerShell from the desktop, which is normal.
`Test-NetConnection` was **not** visible: Event 1 records the command line only **when the process starts**, and I typed the command **afterwards**. To see typed commands, enable **PowerShell Script Block Logging (Event 4104)**. That's a collection gap.

**Q6. Why does "did it succeed?" change severity?**
A blocked or failed connection is only an **attempt**. A **successful** one means a **live channel** to the attacker: they can send commands and pull out data. That's a **confirmed compromise**, so severity goes up and containment becomes urgent. (It has nothing to do with admin rights: any user can run `Test-NetConnection`.)

### Alert 3: the sensor kill
**Q7. Rule, level, gap and why**
Rule **100303**, level **12**, T1562.001. Kill (7034 `TimeCreated`) **13:49:35 UTC** → alert **13:51:55 UTC** = **gap ≈ 2 min 20 s**.
**Why:** while the agent is dead, nobody reads the event log, so the 7034 waits on WIN-TGT. The restarted agent sends it only because **`only-future-events = no`** makes it read the events it missed. The alert can never arrive before the restart. If the attacker never restarts the agent, 100303 never fires, and only **100301** (disconnected, after about 2 minutes of silence) would show the outage.

**Q8. The low-level agent alert, and why it misleads**
A level 3 *"Wazuh agent started"* alert at 13:51:55.721 UTC (rule 503 in my Phase 10 notes; the dashboard showed 583, still to be checked).
`taskkill /F` gives the agent no chance to say goodbye, so there's **no 506 (stopped)**. The outage was too short for a **504 (disconnected)**. On its own, the alert looks like a **routine restart**. In my Phase 10 baseline it was the **only** trace of the kill, until rule 100303 was written.
Bonus: a **503 with no 506 before it** = the agent came back without ever saying it stopped, so it was **killed or crashed**, which is suspicious.

### The whole incident
**Q9. Timeline (all UTC; dashboard and WIN-TGT times −3 h)**
| Time (UTC) | Event | Source of the time |
|---|---|---|
| ~10:46:29 | Nmap SYN scan of 1000 ports starts (Kali → WIN-TGT) | Nmap output / first 5152 |
| 10:46:31 | First **100501** port-scan alert (L10) | Dashboard 13:46:31 |
| 10:46:59 | Last blocked packet (5152) | WIN-TGT 13:46:59 |
| 12:39:20 | **100510**: PowerShell (labadmin) → 10.10.10.50:4444 (L12) | Dashboard 15:39:20 |
| 13:49:35 | Wazuh agent force-killed (7034) | WIN-TGT 16:49:35 |
| 13:51:55.721 | Agent started (L3) | Dashboard 16:51:55 |
| 13:51:55.822 | **100303** possible sensor kill (L12) | Dashboard 16:51:55 |

**Attack activity:** 10:46 → 13:49 UTC (≈3 h). **Blind spot:** 13:49:35 → 13:51:55 (2 min 20 s), when nothing on WIN-TGT was seen by the SIEM.

**Q10. Incident note**
- **When:** 2026-12-07, 10:46–13:51 UTC
- **Where:** source 10.10.10.50 (unknown internal device) → WIN-TGT 10.10.10.20, user labadmin
- **What:** (1) a **confirmed** SYN port scan of 1000 ports, blocked by the host firewall (T1046, 166 correlated alerts); (2) PowerShell in labadmin's session made a **successful** connection to 10.10.10.50:4444 (T1571, T1059.001); (3) the Wazuh agent was force-killed and restarted, which needs admin rights (T1562.001)
- **Impact:** **confirmed** C2 channel from WIN-TGT, and admin-level activity in labadmin's session. **Unknown:** activity during the 2 min 20 s sensor outage. No data loss proven
- **Severity:** **High**. Compromise is confirmed, but no damage is proven (Critical = confirmed damage). Escalate **immediately**. It's higher than any single alert because, together and from **one IP**, the alerts show an attacker moving through the kill chain: recon → foothold → defense evasion
- **Recommendations:**
  1. **Isolate the host** WIN-TGT (not "the IP address")
  2. **Block** 10.10.10.50 at the network and host firewalls
  3. **Find** how an unknown device got onto the internal network
  4. **Review WIN-TGT's local logs** for the blind spot (13:49–13:51 UTC)
  5. **Reset labadmin's credentials**, **preserve evidence**, enable Script Block Logging, and **escalate to Tier 2/IR now**

**Q11. Which Phase 10 simulation had the detection gap?**
**Simulation 2, the C2 beacon.** The Sysmon Event 3 **arrived**, but it was claimed by the deeper built-in rule **92101** (PowerShell over TCP). My rule hung off **61605**, so it was never evaluated. The fix was to re-anchor 100510 to `if_sid 92101` (the deepest match wins). Sims 1, 3A and 3B were **collection** gaps.

---

## 5. Quiz questions and answers
| # | Question | Answer |
|---|---|---|
| 1 | The 5 workflow steps | Triage, pivot, scope, timeline, verdict |
| 2 | What is pivoting? Example | Using a value from one alert (IP, process GUID, user, host) as a search to find related events. Today: `sourceAddress:10.10.10.50` to list the probed ports; `processGuid` to find the PowerShell Event 1 |
| 3 | Why did the sensor-kill alert arrive after the restart? Setting? | The 7034 was written while the agent was dead and could only be sent after it restarted. The setting is **`only-future-events = no`** |
| 4 | Why couldn't the host SIEM detect LLMNR poisoning well? | The poisoning happens on the network between hosts, so the host agent never sees the rogue reply. The only host-visible symptom (the System process's SMB login to the attacker) was **filtered by the Sysmon config**. So the fix was prevention: disable LLMNR, NBT-NS and mDNS |
| 5 | Interview: walk me through investigating a high-severity alert | *"First I **triage**: what fired, on which host, when, and how severe. Then I **pivot** on key fields. For a C2 alert, the destination IP and the process GUID show me the parent process and whether the same IP also scanned the network. I **scope** it: did it succeed, and are other hosts involved? I build a **UTC timeline** linking recon, foothold and defense evasion, give a **verdict** backed by evidence, contain the host and escalate. In my lab I did exactly this and correlated a port scan, a PowerShell beacon and a Wazuh agent kill into one incident."* |

---

## 6. Mistakes I made and what I learned from them

| Mistake | Lesson |
|---|---|
| Revision: "the exception still fires = false positive" | It means **a field differs**: fix the exception or triage the event as a possible TP |
| Thought the scan raised no alert | Check time range, **time zone** and level filter. Prove your search before reporting a gap |
| Couldn't explain 1834 vs 166 | 1834 + 166 = 2000. The 12th event becomes 100501 and the counter resets (2000 ÷ 12 ≈ 166) |
| "Only WIN-TGT saw it" with no caveat | With only one agent collecting, absence elsewhere proves nothing |
| Took the scan duration from Nmap | Use **my own evidence** (first and last 5152) |
| Wrote 100501 for the beacon | The beacon is **100510**. One digit sends the next analyst to the wrong alert |
| Didn't explain why `Test-NetConnection` was missing | Event 1 = command line **at launch** only; typed commands need Script Block Logging (4104) |
| "Success matters because the user had admin rights" | Success = a **live C2 channel** = confirmed compromise |
| Didn't explain the 2-minute alert gap | A dead agent can't read logs; `only-future-events = no` delivers the 7034 after the restart |
| Timeline mixed UTC and local times; used the alert time for the kill | Convert **everything** to UTC first; the kill time is the 7034 `TimeCreated` |
| Rated the incident Critical, "could have erased logs" | Day 1 scale: confirmed compromise without proven damage = **High**. Severity follows evidence |
| Typo T1517 | **T1571** Non-Standard Port |
| Q11: described Sim 1 | The **detection** gap was **Sim 2** (anchor 61605 vs 92101) |
| Quiz 5: gave the report format | Describe the **investigation** workflow, with a lab example |
| Used `Get-Date -AsUTC` on PowerShell 5.1 | Use `(Get-Date).ToUniversalTime()` |

---

## 7. Results
| Section | Score |
|---|---|
| Revision | 3 / 4 |
| Investigation | 5 / 11 |
| Quiz | 2.75 / 5 |
| Lab troubleshooting ("missing" alert) | Excellent: link-by-link and evidence-based |

**Skills practised:** running attack simulations in an isolated lab · alert triage · pivoting on IP and ProcessGuid · troubleshooting the collection pipeline · UTC timeline building · correlating alerts into one incident · incident note writing · severity justification
