# Day 06 – How Wazuh Detection Rules Work: Reading the Rules I Wrote

**Focus:** rule anatomy, rule chains (`if_sid`), correlation rules, narrow false-positive exceptions, writing a custom detection
**Tools:** Wazuh 4.14 (dashboard → Server management → Rules), my lab rules file
**Rules analysed:** [`detections/wazuh/local_rules.xml`](https://github.com/EstherNgeno/Virtual-Cybersecurity-Lab/blob/main/detections/wazuh/local_rules.xml) from my Virtual-Cybersecurity-Lab (Phases 5 and 10)
**MITRE ATT&CK:** T1003.001 LSASS Memory · T1036 Masquerading · T1046 Network Service Discovery · T1562.001 Disable or Modify Tools · T1547.001 Registry Run Keys / Startup Folder · T1546.011 Application Shimming

---

## 1. What I learned

### Anatomy of a rule (my rule 100510)
```xml
<rule id="100510" level="12">
  <if_sid>92101</if_sid>
  <field name="win.eventdata.destinationPort" type="pcre2">^4444$</field>
  <description>Possible C2 beacon: PowerShell connected to $(win.eventdata.destinationIp):4444 ...</description>
  <mitre><id>T1571</id><id>T1059.001</id></mitre>
</rule>
```
| Part | Meaning |
|---|---|
| `id` | Unique number. Custom rules use **100000–120000** so they never clash with built-in rules |
| `level` | **0 = never alert** · 3–7 low to medium · **10 high** · **12+ critical**. Alerts start at level 3 |
| `if_sid` | Only evaluate this rule if the **parent rule** already matched |
| `field` | Extra condition on one event field. `^` = start, `$` = end, `(a\|b)` = either, `(?i)` = ignore case, `\.` = a real dot |
| `negate="yes"` | Flips the field: alert when it does **NOT** match |
| `$(field)` | Copies an event value into the alert text |
| `mitre` | ATT&CK tags, which power the dashboard's MITRE view |

In this rules file, **one real backslash is written as `\\\\`** (escaped once for the event JSON and once for the regex).

### The deepest matching rule wins
```
60000 Windows event
 └ 60004 Sysmon
    └ 61605 Sysmon Event 3 (network connection)
       └ 92101 PowerShell over TCP            level 4
          └ 100510 ...to port 4444            level 12  ← fires
```
A custom rule must hang off the **deepest rule that already claims the event**. My Phase 10 rule first failed because it was attached to 61605 while 92101 was deeper. A child rule that matches replaces its parent (100121 level 12 over 100120 level 10).

### Correlation rules: many events → one alert
`frequency="12" timeframe="20"` + `if_matched_sid 100500` + `same_field sourceAddress` = *12 blocked packets within 20 seconds from the same source IP → port-scan alert.*
The built-in brute-force rule **60204** works the same way: `frequency="$MS_FREQ"` (a variable, 8 in the standard ruleset) within `timeframe="240"` seconds, correlating `if_matched_group authentication_failed` (logon-failure rules such as 60122).

### Narrow false-positive exceptions
A **level 0 child** silences one proven-harmless event. It must match **user + exact image path + exact command line or target path**, never just a process name. A lazy exception becomes a blind spot an attacker can use.

### Safe rule deployment
1. `/var/ossec/bin/wazuh-analysisd -t` checks the syntax first, because a broken rules file can stop the manager and take the SIEM down
2. Restart the manager, **re-run the activity**, and confirm the alert in `alerts.json`
3. **Commit** the rule to Git so the repo matches the running server

---

## 2. Demonstration: rule 100303 in plain English
```xml
<rule id="100303" level="12">
  <if_sid>61102</if_sid>
  <field name="win.system.eventID" type="pcre2">^(7034|7031)$</field>
  <field name="win.eventdata.param1" type="pcre2">(?i)^wazuh$</field>
  <description>Wazuh agent service terminated unexpectedly: possible sensor kill</description>
  <mitre><id>T1562.001</id></mitre>
</rule>
```
*"If a Windows System error event reports that the **Wazuh** service crashed (7034) or crashed and was restarted (7031), raise level 12, because killing the sensor is a classic defence-evasion step."* Matching both IDs means changing the service's recovery setting doesn't dodge it.
**Limitation:** if the agent is stopped and never restarts, the 7034 is never delivered (Finding 10.1). Good detections document what they **don't** catch.

---

## 3. Revision questions and answers (Day 5 misses)
| Question | Answer |
|---|---|
| A SYN gets no reply. Port state and cause? | **Filtered**: a firewall silently drops the packet |
| What should replace Telnet? | **SSH** |
| Two packet signs of an Nmap scan | Same source port for every probe; bursts of SYNs within milliseconds (also: TCP window 1024 on SYN-scan probes, RST sent after the SYN/ACK) |

---

## 4. Investigation questions and answers

### Part A: my rules in plain English
**1. 100110 (LSASS memory read)**
```xml
<if_sid>61612</if_sid>
<field name="win.eventdata.targetImage" ...>(?i)lsass\.exe$</field>
<field name="win.eventdata.grantedAccess" ...>(?i)^0x[0-9a-f]*[13579bdf][0-9a-f]$</field>
```
*If any process opens **lsass.exe** (Sysmon Event 10) with an access mask that includes **0x10 (PROCESS_VM_READ)**, raise level 12, because reading LSASS memory is how Mimikatz-style tools dump credentials (T1003.001).*
The 0x10 bit lives in the **second-to-last hex digit**. If that digit is odd, the bit is set:

| grantedAccess | 2nd-to-last digit | Reads memory? |
|---|---|---|
| `0x1010` (Mimikatz) | 1 (odd) | Yes, alert |
| `0x1400` (normal process query) | 0 (even) | No |
| `0x1FFFFF` (full access) | F (odd) | Yes, alert |

**Bypass:** if the Sysmon config doesn't log that Event 10 there is a **collection gap**, and editing the Sysmon config to cause one trips **100100**. Other options: dump credentials without touching LSASS (SAM/NTDS files), or reuse a handle that another process already has open.

**2. 100121 (PsExec pipe, unexpected process)**
*If the `psexesvc` named pipe is created by a process that is **not** `PSEXESVC.exe`, raise level 12, because something is impersonating PsExec (a renamed service or an Impacket-style clone, T1036).* `negate="yes"` means "alert when the image does **not** match". **Bypass:** use a different pipe name (`PsExec -r`), or switch to WMI or WinRM.

**3. 100501 (port scan)**
*12 firewall-blocked packets (Event 5152, rule 100500) from the **same source IP** within **20 seconds** → level 10 port-scan alert (T1046).*
- **frequency:** how many matching events are needed
- **timeframe:** the window they must fall within (seconds)
- **same_field:** they must share the same value in that field (here, the source IP)

**Bypass:** scan slowly so you stay under 12 per 20 seconds, or spread the scan across several source IPs.

**4. 100206 (sdbinst exception)**
Silences rule 92058 **only** when the user is SYSTEM, the image is exactly `C:\Windows\System32\sdbinst.exe`, and the command line is exactly `sdbinst.exe -m -bg` (routine Windows compatibility-database maintenance).
**Still alerts:** sdbinst run by labadmin; sdbinst from another folder; `sdbinst.exe evil.sdb`, which installs a custom shim for persistence (T1546.011).

### Part B: exception for the Day 4 svchost false positive (rule 61618)
The real event (Day 4): image `C:\Windows\System32\svchost.exe`, parentImage blank (boot time, before Sysmon could record it), commandLine `C:\WINDOWS\system32\svchost.exe -k wsappx -p`, user SYSTEM.
```xml
<rule id="100208" level="0">
  <if_sid>61618</if_sid>
  <field name="win.eventdata.user" type="pcre2">^NT AUTHORITY\\\\SYSTEM$</field>
  <field name="win.eventdata.image" type="pcre2">(?i)^C:\\\\Windows\\\\System32\\\\svchost\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)^C:\\\\Windows\\\\system32\\\\svchost\.exe -k wsappx -p$</field>
  <description>Exception: boot-time SYSTEM svchost (wsappx) with no parent recorded (61618)</description>
</rule>
```
Optionally narrow it further with a parentImage-empty condition (test how Wazuh treats a missing field vs an empty one).

**Fakes that would still alert** (one per field):
1. **Wrong user:** svchost running as labadmin. Real svchost never runs as a logged-in user
2. **Wrong path:** `C:\Users\Public\svchost.exe` or `C:\Windows\svchost.exe` (T1036.005)
3. **Wrong command line:** no `-k`, a different group, or extra text after `-p`

### Part C: new detection, Run key pointing to a user-writable folder
```xml
<rule id="100520" level="12">
  <if_sid>92302</if_sid>
  <field name="win.eventdata.details" type="pcre2">(?i)(\\\\AppData\\\\Local\\\\Temp\\\\|\\\\Users\\\\Public\\\\)</field>
  <description>Run key persistence pointing to a user-writable folder: $(win.eventdata.details)</description>
  <mitre><id>T1547.001</id></mitre>
</rule>
```
No `^`/`$` because the folder can appear anywhere in the path ("contains").
**Limitations:** other user-writable folders (`AppData\Roaming`, `ProgramData`, `Downloads`) are not covered; the value may be stored unexpanded as `%TEMP%\evil.exe`; and it only fires when parent 92302 fires (Run key set by a command-line tool). It still needs testing in the lab before deployment.

### Part D: built-in rules on the dashboard
1. **60204:** frequency `$MS_FREQ` (8), timeframe **240** seconds, correlating `if_matched_group authentication_failed` (logon-failure rules such as 60122, from Event 4625). It does not use `if_sid`.
2. **92217 vs my exception 100205:** 100205 silences 92217 **only** when SYSTEM's `C:\Program Files\Windows Defender\MpCmdRun.exe` writes `UpdatePlatform.exe` or `mpam-*.exe` into `C:\Windows\SystemTemp\<GUID>MpCommU\`. **It does not explain the Day 4 alert.** If the exception had matched, the alert would never have appeared. The alert fired, so at least one field was different, which makes it a **different event that needs its own triage** (image, targetFilename, user). *Match by fields, never assume.*

### Q5. Why not attach every custom rule to 60000?
Deeper built-in rules (such as 92101) claim the event first, so a rule hanging off 60000 would **never be evaluated**. It would also be far too broad: more processing, and more false positives.

### Q6. What to run before restarting the manager?
`/var/ossec/bin/wazuh-analysisd -t`. It validates the rules syntax, because a broken rules file can stop the manager from starting and take the whole SIEM offline.

---

## 5. Quiz questions and answers
| # | Question | Answer |
|---|---|---|
| 1 | What does `if_sid` do? | The child rule is only evaluated when the parent rule has matched |
| 2 | What is a level 0 child rule for? | To silence a specific, proven-harmless event that its parent would otherwise alert on |
| 3 | `frequency="12" timeframe="20"` + `same_field sourceAddress` | 12 matching events within 20 seconds, all from the same source IP, trigger one alert |
| 4 | Why match user + exact path + command line? | A process-name-only exception would also silence a renamed, relocated or misused copy, giving the attacker a blind spot |
| 5 | Interview: a rule produces hundreds of FPs a day. What do you do? | First **confirm** they really are false positives and find the common pattern (user, path, command line, host, schedule). Then write a **narrow exception** for exactly that pattern instead of disabling the rule. **Test** it (`wazuh-analysisd -t`, re-run the benign and the malicious activity) so the noise stops and real attacks still alert. **Document** it with evidence, get it **peer reviewed**, commit it to version control, and **monitor** alert volume afterwards |

---

## 6. Mistakes I made and what I learned from them

| Mistake | Lesson |
|---|---|
| Wrote `-k wsappx$` from memory | The real command line was `-k wsappx -p`. **Build exceptions from the exact event values**: one character decides whether the rule matches |
| Used `\\` instead of `\\\\` in the full rule | In this rules file, one backslash = `\\\\`. Otherwise no path field matches |
| Left the command-line pattern unanchored | Without `$`, extra arguments would also be silenced |
| Said 100206 "prevents an unnecessary alert" | Say **exactly what** is silenced and **what still alerts** |
| Generic bypass ("use another technique") | Name a bypass specific to the rule (e.g. a Sysmon collection gap, a renamed pipe) |
| Described `negate` as a "trusted list" | `negate="yes"` = alert when the field does **not** match |
| Pasted the Part B rule as Part C | Re-read the task; Part C was a new level 12 detection |
| Missed 60204's parent | It correlates `if_matched_group authentication_failed`, not an `if_sid` |
| Unsure about 92217 vs 100205 | If an exception had matched, there would be no alert. An alert means a field differed, so triage it as a different event |
| Called level 12 "high" | 10 = high, **12+ = critical** |

---

## 7. Results
| Section | Score |
|---|---|
| Revision | 3 / 3 |
| Investigation | 36 / 60 |
| Quiz | 4.5 / 5 |

**Skills practised:** reading Wazuh rules · rule chaining and the deepest-match principle · correlation rules · writing narrow false-positive exceptions · writing a custom ATT&CK-tagged detection · safe rule testing and deployment · explaining FP tuning in interview terms
