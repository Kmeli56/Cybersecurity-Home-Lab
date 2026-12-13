# Module 01 — Network Reconnaissance with Nmap

**Lab Report: Host Discovery, Service Fingerprinting and Vulnerability Validation**

| | |
|---|---|
| **Analyst** | Kofi M. Edi |
| **Date** | December 2026 |
| **Target** | Metasploitable2, `10.10.10.10` (intentionally vulnerable VM) |
| **Scope** | Isolated VirtualBox host-only network `10.10.10.0/24` |
| **Rules of engagement** | Identification only. No exploitation. No traffic outside the lab. |
| **French lab journal** | [JOURNAL_FR.md](JOURNAL_FR.md) |

---

## 1. Executive Summary

A reconnaissance assessment was performed against a single Linux host in an isolated lab. The host exposes **23 open TCP ports** among the 1,000 most common ports. Many of them run **obsolete or deliberately weakened services**.

After checking every candidate vulnerability against authoritative sources, the assessment confirmed:

- **3 critical issues** allowing remote takeover without credentials:
  - an unauthenticated root shell on port 1524;
  - the backdoored vsftpd 2.3.4;
  - the backdoored UnrealIRCd 3.2.8.1.
- **1 high-risk remote code execution issue** in Samba 3.0.20. Both its version and the required configuration were verified.
- **1 high-risk denial-of-service issue** in Apache 2.2.8.
- **Several cleartext and over-exposed services** (telnet, r-services, databases, VNC, X11, NFS).

One apparent **CVSS 10.0 finding (ProFTPD, CVE-2010-4221) was rejected as a false positive**. The vulnerable code was introduced in a later release than the one installed.

**Key takeaway:** the most dangerous exposure (port 1524) has **no CVE at all**. It is a configuration failure. Risk must be judged from evidence and context, not from CVE lookups alone.

---

## 2. Objective

1. Discover live hosts on the lab segment and understand how each discovery technique behaves.
2. Identify every exposed service and its exact version.
3. Correlate versions with known vulnerabilities, **validate each one against authoritative sources**, and rank the risks.
4. Test a hardening measure (web server banner minimization), measure its effect, and roll it back cleanly.

## 3. Lab Setup

| Component | Details |
|---|---|
| Hypervisor | Oracle VirtualBox on a Windows host |
| Network | Host-only `10.10.10.0/24`, DHCP disabled, host adapter `10.10.10.1` |
| Analyst VM | Kali Linux 2026.3. `eth1` = `10.10.10.5`. NAT adapter disconnected during testing |
| Target VM | Metasploitable2, static `10.10.10.10` |
| Tools | Nmap (with NSE), searchsploit (offline Exploit-DB), netcat, curl, Python 3, grep, awk, comm, tee |
| Safeguards | VirtualBox snapshots before and after exercises. Every configuration change was backed up and restored |

## 4. Methodology

| Phase | Technique | Exercises |
|---|---|---|
| 1. Host discovery | Nmap ping scans (`-sn`), comparison of ARP, ICMP and TCP probes, DNS resolution cost, change detection | 1.1 – 1.9 |
| 2. Service fingerprinting | `-sV` version detection, scope and intensity tuning, manual banner grabbing | 2.1 – 2.6 |
| 3. Data handling | XML output (`-oX`) parsed with a custom Python script | 2.7 |
| 4. Hardening test | Apache `ServerTokens` / `ServerSignature`, before and after comparison, rollback | 2.8 |
| 5. Vulnerability validation | NSE scripts, manual IRC session, searchsploit, CVE references in exploit modules, NVD, vendor and Debian advisories, configuration review | 2.9 |

**Validation rule applied to every finding:** a CVE is attributed to a service **only after confirming that the exact installed version falls inside the affected range**, and that any required configuration is present.

---

## 5. Findings

### 5.1 Host discovery (Command 1)

| Host | Identification | Discovery reason |
|---|---|---|
| `10.10.10.1` | Windows host adapter. MAC `0A:00:27:00:00:16` (locally administered) | ARP |
| `10.10.10.5` | Kali (analyst) | localhost-response |
| `10.10.10.10` | Metasploitable2. MAC `08:00:27:BE:A8:A0` (VirtualBox NIC) | arp-response |

Observations:

- **Disabling DNS resolution (`-n`)** cut the scan time from 3.03 s to 2.04 s.
- **An iptables rule dropping ICMP did not hide the target.** On the same Layer-2 segment, Nmap uses ARP, which a host must answer.
  - With ARP disabled and ICMP only (`--disable-arp-ping -PE`), the host appeared **down**.
  - With TCP probes (`-PS22,80,443 -PA80`), it was detected again (`syn-ack ttl 64`).
  - **Conclusion:** blocking ping is not concealment.
- **Unprivileged scanning (`--unprivileged`)** found only 2 hosts and showed no MAC addresses. The Windows firewall hid `10.10.10.1` from TCP-connect probes.
  - Kali's Nmap normally gets raw-socket capabilities (`cap_net_raw`, `cap_net_admin`) even without `sudo`, which explains the different results.
- **Change detection:** a daily-baseline workflow (`-oG` + `awk` + `comm -13`) correctly flagged a new host (`10.10.10.50`) added during the exercise.

### 5.2 Service inventory (exercise 2.1)

`sudo nmap -n -sV 10.10.10.10` found **23 open ports out of 1,000** in about 13 s. Full output: [`evidence/cmd2/2.1-versions.txt`](evidence/cmd2/2.1-versions.txt).

| Port | Service / Version |
|---|---|
| 21 | vsftpd 2.3.4 |
| 22 | OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) |
| 23 | Linux telnetd |
| 25 | Postfix smtpd |
| 53 | ISC BIND 9.4.2 |
| 80 | Apache httpd 2.2.8 (Ubuntu) DAV/2 |
| 111 | rpcbind 2 |
| 139 / 445 | Samba smbd (refined to **3.0.20-Debian** in 2.9) |
| 512 / 513 / 514 | rexec, rlogin, rsh (netkit) |
| 1099 | Java RMI registry |
| **1524** | **bindshell: "Metasploitable root shell"** |
| 2049 | NFS 2-4 |
| 2121 | ProFTPD 1.3.1 |
| 3306 | MySQL 5.0.51a-3ubuntu5 |
| 5432 | PostgreSQL 8.3.0 – 8.3.7 |
| 5900 | VNC (protocol 3.3) |
| 6000 | X11 (access denied) |
| 6667 | UnrealIRCd (refined to **3.2.8.1** in 2.9) |
| 8009 | AJP13 (Apache JServ 1.3) |
| 8180 | Apache Tomcat / Coyote JSP 1.1 |

![Service inventory](screenshots/2.1-versions.png)

### 5.3 Fingerprinting accuracy and tuning (2.2 – 2.6)

- **Scope (2.2):** limiting the scan to `-p21,22,80` still took about 6.65 s. Most of the cost comes from the `-sV` probes, not from the number of ports.
- **Intensity (2.4):** `--version-light` (11.76 s) was barely faster than `--version-all` (12.07 s), but it was **less accurate**:
  - it missed the rpcbind version on port 111;
  - it **mislabelled NFS (2049) as rpcbind**.

  The saving of a fraction of a second does not justify the loss of accuracy.
- **Independent confirmation (2.5):** a raw `netcat` connection returned `SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1`, identical to Nmap's result.
- **Port name vs actual service (2.6):** port 31337 first showed as `closed` with the label "Elite". That label comes only from Nmap's `nmap-services` lookup table.
  - After starting a test web server on that port, `-sV` correctly identified `SimpleHTTPServer 0.6 (Python 2.5.2)`.
  - **Lesson:** a port number says nothing reliable about the service actually running on it.

### 5.4 Automation (2.7)

Scan results were exported to XML (`-oX`) and parsed with a short Python script, [`extract_xml.py`](evidence/cmd2/extract_xml.py), to produce a port / product / version list for reporting. Known limitation: the `extrainfo` field (for example `(Ubuntu) DAV/2`) is not yet extracted.

### 5.5 Hardening test: web banner minimization (2.8)

| | Before | After `ServerTokens Prod` + `ServerSignature Off` |
|---|---|---|
| `Server:` header | `Apache/2.2.8 (Ubuntu) DAV/2` | `Apache` |
| `X-Powered-By:` header | `PHP/5.2.4-2ubuntu5.10` | **still exposed** |
| 404 page signature | present | removed |
| Nmap `-sV` | `Apache httpd 2.2.8 ((Ubuntu) DAV/2)` | `Apache httpd` (still showed the PHP version) |

- `ServerSignature` had to be changed **both globally** (`apache2.conf`) **and in the virtual host** (`sites-available/default`), because the vhost setting overrides the global one.
- PHP leaks its version separately. A complete fix also requires `expose_php = Off` in `php.ini`.
- All changes were backed up (`.bak`), reverted, and the original banner was re-verified from Kali.

![Before hardening](screenshots/2.8-avant.png)
![After hardening](screenshots/2.8-apres.png)

### 5.6 Vulnerability validation (2.9)

**Step 1. Precise versions**

- `smb-os-discovery` returned `Samba 3.0.20-Debian`.
- The `irc-info` NSE script returned nothing, probably because of slow reverse-DNS and ident lookups on the server. A **manual IRC session** with netcat (`NICK`, `USER`, `VERSION`, `QUIT`) confirmed `Unreal3.2.8.1` twice, in reply 002 and in reply 351.

![Precise versions](screenshots/2.9-versions-precises.png)
![IRC version](screenshots/2.9-irc-version.png)

**Step 2. Correlation**

- **searchsploit**, offline, was run for each version.
- **CVE references** were read from the Metasploit modules themselves (`16320.rb` → CVE-2007-2447, `16922.rb` → CVE-2010-2075).
- **Range interpretation mattered.** The title `Samba < 3.0.20 - Remote Heap Overflow` does **not** apply to 3.0.20, because `<` means "strictly before".

![searchsploit](screenshots/2.9-searchsploit.png)
![CVE references](screenshots/2.9-cve-references.png)

**Step 3. Authoritative validation**

| CVE | Service | Affected range (source) | Installed | Applies? |
|---|---|---|---|---|
| CVE-2011-2523 | vsftpd | 2.3.4 **downloaded 2011-06-30 → 2011-07-03** (NVD / Red Hat) | 2.3.4 | Yes. Version matches the compromised release (see note) |
| CVE-2007-2447 | Samba | 3.0.0 → 3.0.25rc3, **requires `username map script`** (NVD) | 3.0.20 | **Yes. Version and configuration both confirmed** |
| CVE-2010-2075 | UnrealIRCd | 3.2.8.1 **from certain mirrors, Nov 2009 → Jun 2010** (NVD, vendor advisory) | 3.2.8.1 | Yes. Version matches the compromised release (see note) |
| CVE-2011-3192 | Apache httpd | 2.2.x → 2.2.19 (NVD) | 2.2.8 | Yes |
| CVE-2010-4221 | ProFTPD | "before 1.3.3c" (NVD), **introduced in 1.3.2rc3** (Debian) | 1.3.1 | **No. False positive rejected** |

> **Note on supply-chain backdoors.** For vsftpd and UnrealIRCd, only copies distributed during a specific compromise window contain the backdoor, so the version number alone is not proof. Metasploitable2 is publicly documented as shipping the backdoored builds. Per the rules of engagement, neither backdoor was triggered.

Configuration precondition for Samba, checked on the target:

```
$ grep -i "username map" /etc/samba/smb.conf
username map script = /etc/samba/scripts/mapusers.sh
```

![Samba configuration](screenshots/2.9-samba-config.png)
![NVD Samba](screenshots/2.9-nvd-samba.png)
![NVD vs Debian (ProFTPD false positive)](screenshots/2.9-debian-proftpd.png)

---

## 6. Risk Analysis

The lab rating combines the CVSS base score with **real-world factors**: is authentication required, does a public exploit exist, is the vulnerable configuration confirmed?

| Priority | Port / Service | Reference | NVD CVSS | Lab rating | Impact |
|---|---|---|---|---|---|
| 1 | 1524 bindshell | No CVE. CWE-306 (Missing Authentication) | — | **Critical** | Root shell to anyone who connects |
| 2 | 21 vsftpd 2.3.4 | CVE-2011-2523 | 9.8 Critical (v3.1) | **Critical** | Remote takeover (backdoor shell on 6200/tcp) |
| 3 | 6667 UnrealIRCd 3.2.8.1 | CVE-2010-2075 | 7.5 High (v2.0) | **Critical** | Remote command execution, no authentication |
| 4 | 139/445 Samba 3.0.20 | CVE-2007-2447 | 6.0 Medium (v2.0) | **High** | Remote command execution. Configuration confirmed, public exploit module |
| 5 | 80 Apache 2.2.8 | CVE-2011-3192 | 7.8 High (v2.0) | **High** | Denial of service, exploited in the wild in 2011 |
| 6 | 23, 512-514 telnet / r-services | No CVE. CWE-319 (Cleartext Transmission) | — | **High** | Credentials readable on the network |
| 7 | 3306, 5432, 5900, 6000, 2049, 1099, 8009, 8180 | Exposure, not yet assessed in depth | — | **Medium** | Sensitive services reachable from the network |
| 8 | 80 banners (Apache, PHP) | Information disclosure | — | **Low** | Helps attackers target known flaws |
| 9 | 2121 ProFTPD 1.3.1 | CVE-2010-4221 **not applicable** | — | **Low** | Obsolete software, cleartext FTP |
| 10 | System clock | Clock about 3 days behind, no NTP | — | **Low** | Unreliable log timestamps during an investigation |
| — | BIND 9.4.2, OpenSSH 4.7p1, PHP 5.2.4 | Not validated in this module | — | Not rated | Outdated. To be assessed |

Two points explain why the ranking differs from a sort by CVSS score:

- Samba's **6.0 (v2.0)** score is ranked High because the precondition is confirmed and a public exploit exists.
- The **#1 risk has no CVSS score at all**.

*CVSS values are NVD base scores as recorded during the lab. Version 2.0 is shown where it was the score reviewed. Some of these older entries may also have a v3.x score.*

## 7. Recommendations

1. **Immediately:**
   - close port 1524;
   - investigate how the bindshell was installed (treat it as an indicator of compromise).
2. **Remove or replace** vsftpd 2.3.4 and UnrealIRCd 3.2.8.1. Install only from trusted sources and **verify signatures or hashes** of downloaded software.
3. **Upgrade Samba** to a supported release. Until then:
   - remove `username map script`;
   - restrict ports 139/445 to trusted hosts.
4. **Upgrade Apache**. Keep `ServerTokens Prod` and `ServerSignature Off`, globally and per virtual host, and set `expose_php = Off`.
5. **Disable telnet, rexec, rlogin and rsh.** Use SSH with key-based authentication.
6. **Apply default-deny host firewalling.** Expose databases, VNC, X11, NFS, RMI and AJP only to the systems that need them.
7. **Configure NTP** so that log timestamps are reliable.
8. **Patch management:** keep an inventory with versions (the output of this module is a starting point) and review it against advisories regularly.

## 8. Lessons Learned

- **A version number is not proof of a vulnerability.**
  - Check supply-chain compromise windows (vsftpd, UnrealIRCd).
  - Check configuration preconditions (Samba).
  - Check "introduced-in" versions (ProFTPD).
- **Read the range operators.** `<` excludes the version you searched for. NVD's "before X" gives only the fixed version, not the first affected one. Distribution trackers (Debian) can provide that missing lower bound.
- **No result is not a clean bill of health.** searchsploit matches titles, not version ranges.
- **The CVSS score is not the risk.** Exploit availability, authentication requirements and exposure change the priority.
- **The worst finding had no CVE.** Configuration review is as important as vulnerability lookup.
- **Tools can fail silently.** When an NSE script returns nothing, fall back to speaking the protocol manually.
- **Hardening must be verified end to end.** A vhost setting overrides the global one, and PHP leaks its version separately.
- **Operational discipline:**
  - back up before editing and verify before deleting backups;
  - name evidence files consistently;
  - re-read a command recalled with the up-arrow before pressing Enter.

---

## 9. Evidence Index

| File | Content |
|---|---|
| `evidence/cmd2/2.1-versions.txt` | Full `-sV` scan |
| `evidence/cmd2/2.2-ports.txt` | Limited port scope |
| `evidence/cmd2/2.3-vsftpd.txt` | searchsploit vsftpd 2.3.4 |
| `evidence/cmd2/2.4-light.txt`, `2.4-all.txt` | Version intensity comparison |
| `evidence/cmd2/2.5-banniere.txt` | Manual SSH banner |
| `evidence/cmd2/2.6-port-31337.txt` | Port label vs real service |
| `evidence/cmd2/2.7-scan.xml`, `2.7-extraction.txt`, `extract_xml.py` | XML export and parser |
| `evidence/cmd2/2.8-avant.txt`, `2.8-apres.txt` | Banner hardening before / after |
| `evidence/cmd2/2.9-samba.txt`, `2.9-irc.txt`, `2.9-irc-version.txt` | Precise versions |
| `evidence/cmd2/2.9-ss-*.txt`, `2.9-cve-*.txt` | Correlation evidence |
| `screenshots/` | Screenshots referenced in this report |

## 10. References

- NVD: [CVE-2011-2523](https://nvd.nist.gov/vuln/detail/CVE-2011-2523) · [CVE-2007-2447](https://nvd.nist.gov/vuln/detail/CVE-2007-2447) · [CVE-2010-2075](https://nvd.nist.gov/vuln/detail/CVE-2010-2075) · [CVE-2011-3192](https://nvd.nist.gov/vuln/detail/CVE-2011-3192) · [CVE-2010-4221](https://nvd.nist.gov/vuln/detail/CVE-2010-4221)
- Debian Security Tracker: [CVE-2010-4221](https://security-tracker.debian.org/tracker/CVE-2010-4221)
- Samba security advisory: [CVE-2007-2447](http://samba.org/samba/security/CVE-2007-2447.html)
- UnrealIRCd advisory (cited by NVD): unrealsecadvisory.20100612
- MITRE CWE: [CWE-306](https://cwe.mitre.org/data/definitions/306.html) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)
