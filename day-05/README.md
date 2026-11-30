# Day 05 – Wireshark & Nmap with My Own Lab Captures

**Focus:** reading TCP flags and port states from packets, SYN vs connect scans, cleartext credentials, interpreting Nmap reports
**Tools:** Wireshark, Nmap 7.99 (output), my Phase 6–7 lab evidence
**Evidence analysed** (from [Virtual-Cybersecurity-Lab/evidence](https://github.com/EstherNgeno/Virtual-Cybersecurity-Lab/tree/main/evidence)):
| File | Shows |
|---|---|
| `phase7-syn-vs-connect.pcapng` | Nmap SYN scan vs connect scan of LNX-TGT |
| `phase6-ftp-cleartext.pcapng` | Cleartext FTP logins to LNX-TGT |
| `p7-04-full.nmap` | Full-port, version and OS scan of LNX-TGT |
| `phase7-wintgt-scan.pcapng` | Scan of WIN-TGT through its firewall |

**MITRE ATT&CK:** T1046 Network Service Discovery · T1040 Network Sniffing · T1190 Exploit Public-Facing Application (vulnerable services)
All traffic is from my isolated lab network (10.10.10.0/24). The credentials are Metasploitable's public lab account.

---

## 1. What I learned

### Wireshark essentials
| Task | How |
|---|---|
| Filter | Display filter bar (turns green when valid) |
| Read flags | Packet details → *Transmission Control Protocol → Flags*, or the Info column |
| Read a conversation | Right-click → **Follow → TCP Stream** |
| Who talked to whom | **Statistics → Conversations → TCP** |

| Filter | Shows |
|---|---|
| `ftp` | FTP commands and replies |
| `tcp.flags.syn==1 && tcp.flags.ack==0` | Connection attempts |
| `tcp.flags.syn==1 && tcp.flags.ack==1` | SYN/ACK replies (open ports) |
| `tcp.flags.reset==1` | Resets |
| `arp` | Local address lookups |

### Port states on the wire
| Nmap state | Packets |
|---|---|
| **open** | SYN → **SYN/ACK** |
| **closed** | SYN → **RST/ACK** |
| **filtered** | SYN → **no reply** (a firewall silently dropped it) |

### SYN scan vs connect scan
| | SYN scan (`-sS`) | Connect scan (`-sT`) |
|---|---|---|
| Open port | SYN → SYN/ACK → **RST** (no handshake) | SYN → SYN/ACK → **ACK** → RST/ACK (full handshake) |
| Needs root | Yes (raw packets) | No |
| Fingerprints | Window **1024**, same source port | Normal window, different source ports |
| Defender view | Often not logged by applications; firewalls and IDS can still see it | Completes connections, so services may log it |

### Cleartext protocols and their secure replacements
| Cleartext | Port | Replace with |
|---|---|---|
| FTP | 21 | **SFTP** (or FTPS) |
| Telnet | 23 | **SSH** |
| HTTP | 80 | **HTTPS** |

---

## 2. Demonstration: SYN scan from my own capture
`phase7-syn-vs-connect.pcapng`, 12:56:13, KALI (10.10.10.50) → LNX-TGT (10.10.10.30):
```
.50:61580 → .30:8888   [SYN]       win 1024
.50:61580 → .30:21     [SYN]       win 1024
.50:61580 → .30:22     [SYN]       win 1024
.50:61580 → .30:80     [SYN]       win 1024
.30:8888  → .50        [RST, ACK]  ← closed
.30:21    → .50        [SYN, ACK]  ← open
.50       → .30:21     [RST]       ← Kali aborts, no handshake
.30:22    → .50        [SYN, ACK]  ← open
.30:80    → .50        [SYN, ACK]  ← open
.50       → .30:22     [RST]
.50       → .30:80     [RST]
```
Four SYNs within 1 ms from one source port (61580) with window 1024: the signature of an Nmap SYN scan.

---

## 3. Revision questions and answers
| Question | Answer |
|---|---|
| SYN → SYN/ACK: open or closed? SYN → RST? | SYN/ACK = **open**; RST = **closed** |
| Normal parent of `svchost.exe`? | `services.exe` |
| Finish the rule: "Match by ___, not by ___." | Match by **fields**, not by **time** |
| A suspected compromised account: delete or disable? | **Disable**. Deleting destroys evidence |

---

## 4. Investigation questions and answers

### Part 1: Connect scan (`phase7-syn-vs-connect.pcapng`, 12:56:33, port 80)
**a) Flags of every packet, in order**
```
.50:38106 → .30:80    [SYN]
.30:80    → .50:38106 [SYN, ACK]
.50:38106 → .30:80    [ACK]
.50:38106 → .30:80    [RST, ACK]
```

**b) Handshake and ending**
The three-way handshake is **SYN → SYN/ACK → ACK**. The connection is ended by Kali's **RST/ACK**.

**c) Differences from the SYN scan**
| | SYN scan (12:56:13) | Connect scan (12:56:33) |
|---|---|---|
| Source port | Same port (61580) for every probe | A different port per probe (38106 for port 80) |
| Window size of Kali's SYN | **1024** (crafted by Nmap) | **64240** (normal Linux) |
| Ending | Kali sends **RST** right after the SYN/ACK; no handshake | Kali completes the handshake with **ACK**, then sends **RST/ACK** |

### Part 2: Cleartext FTP (`phase6-ftp-cleartext.pcapng`)
**d) Server software and version:** `220 (vsFTPd 2.3.4)`, the FTP banner.

**e) The three connections**
| Time | What happened | Proof |
|---|---|---|
| 13:20:20 | Connected, received the banner, sent nothing; the server timed out after 5 minutes | **421 Timeout.** (13:25:20) |
| 13:27:17 | Sent `PASS` before `USER` | **503 Login with USER first.** |
| 13:31:32 | `USER msfadmin` → 331 → `PASS msfadmin` | **230 Login successful.** |

**f) Credentials and time:** username `msfadmin`, password `msfadmin`, successful at **13:32:28**.

**g) Follow TCP Stream (successful connection)**
```
220 (vsFTPd 2.3.4)
USER msfadmin
331 Please specify the password.
PASS msfadmin
230 Login successful.
QUIT
221 Goodbye.
```
The whole login, password included, is readable by anyone who captures the traffic (T1040).

### Part 3: Nmap report (`p7-04-full.nmap`)
**h) Options:** `-p-` = scan **all 65,535 TCP ports** · `-sV` = detect **service versions** · `-O` = guess the **operating system** (result: Linux 2.6.9–2.6.33).

**i) Open ports:** **30**.

**j) The three most dangerous findings**
| Port | Finding | Why it's dangerous |
|---|---|---|
| **1524/tcp** | `bindshell` – Metasploitable root shell | Anyone who connects gets a **root shell with no password**. Total compromise in one step |
| **21/tcp** | `vsftpd 2.3.4` | This release shipped with a **deliberate backdoor (CVE-2011-2523)**: a username ending in `:)` opens a root shell on port 6200. Public exploit available |
| **23/tcp** | `telnet` (Linux telnetd) | Remote login with **credentials in cleartext**, which can be captured and reused (as seen with FTP in Part 2) |

Also high-risk: UnrealIRCd on 6667 (backdoored release), distccd on 3632 (remote code execution), VNC on 5900, and the r-services on 512–514 (cleartext, trust-based logins).

### Part 4: WIN-TGT scan (`phase7-wintgt-scan.pcapng`)
**k) TCP replies from WIN-TGT:** **zero**. Nmap calls ports that never reply **filtered**: the Windows firewall dropped every probe silently.

**l) Ports probed:** about **1,007** different ports (Nmap's top 1000 plus a few extra) in about **2,022 SYN packets** (each port was probed roughly twice).

**m) Repeated ARP "who has 10.10.10.10? tell 10.10.10.20"**
10.10.10.10 is **WAZUH-SRV**. WIN-TGT asked **88 times** because its **Wazuh agent was trying to reach the manager**, which was **powered off** during this scan. With no ARP reply, the agent kept retrying. It's the log pipeline broken at the agent → manager step, visible on the wire.

### Q5. Defender's view: would the SIEM have alerted on the WIN-TGT scan at the time of Phase 7?
**No: a collection gap.** The firewall dropped the probes silently. Windows was not auditing dropped packets (Event **5152**), and the Wazuh agent's default configuration filters 5152 anyway, so nothing reached the SIEM. This was fixed in Phase 10 by enabling the audit, un-filtering the agent, and adding rules **100500** (single drop) and **100501** (≥12 drops from one source in 20 s = port scan, T1046).

### Q6. Triage: if a real employee's laptop produced the FTP capture
**Finding:** credentials sent in cleartext over FTP. Anyone on the network path could capture and reuse them. There is no evidence that anyone did, so this is a **credential exposure / insecure protocol** finding, not a confirmed breach.
**Severity: Medium** for the laptop. The server's **vsftpd 2.3.4** is a separate **Critical** vulnerability (backdoored version).
**Recommendations:**
1. Reset the exposed password.
2. Replace FTP with **SFTP** (or FTPS).
3. Patch or decommission the vsftpd 2.3.4 server and check it for signs of the backdoor being used.

---

## 5. Quiz questions and answers
**1. SYN → no reply at all: what port state, and what usually causes it?**
**Filtered.** Usually a **firewall silently dropping** the packet.

**2. Three protocols that send passwords in cleartext, and their replacements?**
**FTP → SFTP**, **Telnet → SSH**, **HTTP → HTTPS**.

**3. What does `-sV` do, and why does it matter to a defender?**
It detects the **software and version** behind each open port. Defenders use it to find **outdated, vulnerable software to patch** before attackers do, and to see their exposure the way an attacker would.

**4. Two signs in packets that suggest a scan came from Nmap?**
A **window size of 1024** on the SYNs; the **same source port** for every probe; **many SYNs to different ports within milliseconds**; an **RST straight after each SYN/ACK** (no handshake).

**5. Interview: "What's the difference between a SYN scan and a full connect scan, and how would each look to a defender?"**
> A SYN scan sends a SYN, and if the port answers SYN/ACK, the scanner immediately sends a RST, so the handshake never completes. It needs root privileges and is fast. A connect scan uses the operating system's normal connect call, so it completes the full three-way handshake and then closes the connection. To a defender, a SYN scan often isn't logged by applications because no connection is ever established, but a firewall or IDS can still see the burst of SYNs, often with a tiny window size and the same source port. A connect scan completes real connections, so the services themselves may log it.

---

## 6. Mistakes I made and what I learned from them

| Mistake | Lesson |
|---|---|
| Compared the RST/ACK's window (251) instead of the SYN's | Compare like with like: Kali's **first SYN** in each scan (1024 vs 64240) |
| Said `-p-` "shows ports" | `-p-` = **all 65,535** ports |
| Counted 36 open ports | Count carefully: **30** |
| Picked cleartext services as the worst findings | **A no-password root shell and a backdoored version** beat cleartext risk. Rank by what the attacker gets and how easily |
| Reported 2,024 (packets) as the number of ports | Packets ≠ ports. Use **Statistics → Conversations** |
| Identified 10.10.10.10 as Kali | 10.10.10.10 is **WAZUH-SRV**; Kali is .50. Check the lab address table |
| Quiz: "no reply = closed" | No reply = **filtered**; closed = RST |
| Quiz: Telnet → Telnet | Telnet → **SSH** |
| Called cleartext FTP a "possible data breach" | Keep conclusions within the evidence: this is credential **exposure**, not a confirmed breach |

---

## 7. Results
| Section | Score |
|---|---|
| Revision | 4 / 4 |
| Investigation | 39 / 60 |
| Quiz | 1.75 / 5 |

**Skills practised:** packet analysis with Wireshark · TCP handshake and port-state analysis · scan-type identification · cleartext credential detection · Nmap report interpretation and risk ranking · CVE research · relating network evidence to SIEM collection gaps
