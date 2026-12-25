# Cybersecurity Home Lab

Hands-on security lab built and documented by **Kofi M. Edi**. I am a graduate student in cybersecurity (UMGC) and an aspiring SOC analyst.

This repository records my practical work step by step. For each module you will find:

- the commands used;
- the raw evidence (scan outputs, scripts);
- the screenshots;
- a professional report in English;
- a detailed lab journal in French.

> **Ethics and scope.** All activity takes place in an **isolated, virtual lab network** that I own and control. The target is **Metasploitable2**, a machine made vulnerable on purpose for training. The work is **identification only**: no vulnerability was exploited. Do not reproduce these techniques against systems you are not authorized to test.

---

## Lab architecture

```
                 Windows host (VirtualBox)
                 Host-only adapter 10.10.10.1
                           |
        ------------------ 10.10.10.0/24 (host-only, DHCP disabled) ------------------
               |                                        |
     Kali Linux 2026.3                         Metasploitable2
     eth1 10.10.10.5 (attacker / analyst)      eth0 10.10.10.10 (static, vulnerable target)
     eth0 NAT disconnected during exercises
```

| Component | Role |
|---|---|
| VirtualBox host-only network `10.10.10.0/24` | Isolated lab segment with no route to the Internet |
| Kali Linux | Analyst workstation (Nmap, searchsploit, netcat, curl, Python, tcpdump, Suricata) |
| Metasploitable2 | Intentionally vulnerable Linux target |
| VirtualBox snapshots | Clean rollback points before and after each exercise |

---

## Modules

| # | Module | Topics | Status |
|---|---|---|---|
| 01 | [Network Reconnaissance with Nmap](01-nmap-recon/) | Host discovery, service/version detection, NSE, CVE validation, OS fingerprinting, Suricata detection rules, full-port and UDP scanning, change detection | ✅ Commands 1–7 complete |
| 02 | Network Traffic Analysis | tcpdump, Wireshark/tshark | ⏳ Planned |
| 03 | Web Security Auditing | HTTP headers, directory enumeration, TLS | ⏳ Planned |
| 04 | Linux Threat Hunting and Hardening | Logs, persistence, SUID, auditd | ⏳ Planned |
| 05 | Digital Forensics | Disk images, timelines, artifacts | ⏳ Planned |
| 06 | Malware Analysis | Static triage, strings, hashing | ⏳ Planned |

---

## Skills demonstrated

- Host discovery and how to interpret it (ARP vs ICMP vs TCP probes, firewall effects)
- Service and version fingerprinting with Nmap, NSE scripts and manual banner grabbing
- Vulnerability correlation (Exploit-DB / searchsploit) and **validation against NVD, vendor and distribution advisories**
- Avoiding false positives (checking version ranges, "introduced-in" versions, configuration preconditions)
- Risk-based prioritization (CVSS vs real-world exploitability)
- Hardening and rollback (Apache banner minimization)
- OS fingerprinting, firewall impact analysis and ground-truth validation
- Detection engineering: packet analysis with tcpdump, custom Suricata rules validated against captured attack traffic
- Scan strategy: fast triage versus full-port coverage, two-phase scanning, UDP service validation with host-side checks
- Exposure monitoring: change detection between scans with `ndiff`
- Threat-informed defense: mapping lab activity to MITRE ATT&CK techniques, with detections and mitigations
- Evidence handling and professional reporting
