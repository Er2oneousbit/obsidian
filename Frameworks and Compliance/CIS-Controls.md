# CIS Controls

#Compliance #Frameworks #CISControls #SecurityControls #Hardening

## What is this?

**CIS Critical Security Controls** (CIS Controls) — a prioritized set of **18 Controls** broken into **153 Safeguards**, published free by the Center for Internet Security (CIS). Each Safeguard is a specific, testable action ("Disable dormant accounts after 45 days of inactivity"). Designed for rapid implementation with immediate risk reduction. Used by SOCs, DevOps teams, and organizations that want a concrete checklist without the overhead of ISO 27001 or a NIST CSF programme.

For a tester, the value is the **Safeguard IDs**: mapping a finding to `CIS 5.3` or `CIS 6.4` gives the client a specific, recognized control to fix, plus a hint at how urgent it is (an IG1 gap is a basic-hygiene failure).

> [!note] **Verified 2026-12-21** against the official **CIS Controls Navigator (v8.1 view)**. Every Safeguard number, title, Implementation Group and frequency below comes from that list; the per-control counts sum to 153, with 56 in IG1. The `trivy` CIS-benchmark command in [[#CIS Benchmarks — the configuration side]] was run on Kali (trivy 0.76.2). `kube-bench`, `prowler` and the Windows tools in that table were **not** run here.

---

## Overview

**CIS Controls vs. Other Frameworks:**
- **NIST CSF** = high-level outcomes ("what to achieve"); flexible, no fixed checklist.
- **ISO 27001** = process-focused management system; certification-heavy.
- **CIS Controls** = tactical, prescriptive checklist; "do these specific things first"; actionable immediately.

**Versions:**

| Version | Released | Shape |
|---|---|---|
| v7 / v7.1 | 2018 / 2019 | 20 controls (v7.1 introduced Implementation Groups) |
| v8 | May 2021 | 18 controls, 153 safeguards, reorganized around activities rather than who manages the device |
| **v8.1** | **June 2024 (current)** | Same 18 controls and 153 safeguards. Adds a **Govern** security function (aligning with NIST CSF 2.0), a **Documentation** asset class, a glossary, and revised safeguard wording |

**v7 → v8 renumbering** (matters when an older report or policy cites v7 numbers):
- v8 **added** Control 15, Service Provider Management.
- v7's **Boundary Defense (12)**, **Limitation of Network Ports (9)** and **Wireless Access Control (15)** were folded into v8 Controls 4, 12 and 13.
- v7's **Controlled Use of Admin Privileges (4)** and **Account Monitoring (16)** became v8 **5 (Account Management)** and **6 (Access Control Management)**.
- Pen testing moved from 20 → 18, and incident response from 19 → 17.

CIS publishes official mappings from v8.1 to NIST CSF 2.0, NIST SP 800-53, ISO 27001, PCI DSS and others. Use those rather than mapping by hand.

---

## Implementation Groups (IGs)

The **Safeguards**, not the Controls, are tiered into three cumulative Implementation Groups:

| IG | Safeguards | Who it's for |
|---|---|---|
| **IG1** | **56** | "Essential cyber hygiene": the minimum for every organization, including small ones with little IT staff |
| **IG2** | +74 = **130** | Organizations with dedicated IT staff, multiple departments, and sensitive data |
| **IG3** | +23 = **153** | Organizations with security specialists, facing skilled and targeted attackers |

> [!warning]
> **Implementation Groups are safeguard-level, not control-level.** IG1 is *not* "Controls 1–6". Its 56 safeguards span **15 of the 18 Controls**; only **13, 16 and 18 have no IG1 safeguards**. Below, each Control lists its safeguards by the lowest IG they belong to.

---

## The 18 Controls (v8.1)

Format per Control: goal → safeguards by lowest IG (number + short title, with the frequency CIS specifies) → why it matters → **tester angle** (what you observe on an engagement that maps here).

### Controls 1–6: Assets, Data, Configuration & Access

#### Control 1: Inventory and Control of Enterprise Assets

**Goal**: Know every device (end-user, network, IoT, servers, cloud and virtual assets) connected to the infrastructure.

- **IG1:** 1.1 detailed asset inventory (review **bi-annually**) · 1.2 address unauthorized assets (**weekly**)
- **IG2:** 1.3 active discovery tool (**daily**) · 1.4 DHCP logging to update inventory (**weekly**)
- **IG3:** 1.5 passive asset discovery (**weekly**)

**Why it matters**: You can't protect what you don't know about. Shadow-IT and forgotten hosts are common footholds.

**Tester angle**: hosts in your sweep that the client didn't know about or left out of scope; forgotten dev/test boxes; unmanaged IoT. → 1.1 / 1.2.

#### Control 2: Inventory and Control of Software Assets

**Goal**: Only authorized, supported software is installed and allowed to run.

- **IG1:** 2.1 software inventory (**bi-annually**) · 2.2 authorized software is currently supported (**monthly**) · 2.3 address unauthorized software (**monthly**)
- **IG2:** 2.4 automated software inventory tools · 2.5 allowlist authorized software · 2.6 allowlist authorized libraries
- **IG3:** 2.7 allowlist authorized scripts

**Why it matters**: Untracked software can't be patched; end-of-life software never will be.

**Tester angle**: EOL OS/apps (Server 2012, PHP 5, an old Tomcat) → 2.2. Your tools and binaries run freely from `C:\Users\Public` or `/tmp` → no allowlisting (2.5). PowerShell or scripts run unrestricted → 2.7.

#### Control 3: Data Protection

**Goal**: Identify, classify, securely handle, retain and dispose of data.

- **IG1:** 3.1 data management process · 3.2 data inventory · 3.3 data access control lists · 3.4 enforce data retention · 3.5 securely dispose of data · 3.6 encrypt data on end-user devices
- **IG2:** 3.7 data classification scheme · 3.8 document data flows · 3.9 encrypt removable media · 3.10 encrypt sensitive data **in transit** · 3.11 encrypt sensitive data **at rest** · 3.12 segment data processing/storage by sensitivity
- **IG3:** 3.13 **data loss prevention (DLP)** · 3.14 log sensitive data access

**Why it matters**: Encryption and tight ACLs limit what a breach exposes.

**Tester angle**: world-readable shares or buckets full of PII/credentials → 3.3. Cleartext protocols carrying sensitive data (HTTP logins, FTP, LDAP without TLS) → 3.10. Unencrypted laptop disks → 3.6. Exfil that nobody noticed → 3.13/3.14, but those are **IG3**, so don't frame a missing DLP as a basic gap for an IG1 client.

#### Control 4: Secure Configuration of Enterprise Assets and Software

**Goal**: Establish and maintain hardened configurations (the CIS **Benchmarks** are the reference; see [[#CIS Benchmarks — the configuration side]]).

- **IG1:** 4.1 secure configuration process · 4.2 secure configuration process for network infrastructure · 4.3 automatic session locking (**15 min** general-purpose OS, **2 min** mobile) · 4.4 firewall on servers · 4.5 firewall on end-user devices · 4.6 securely manage assets and software (version-controlled config, secure management protocols) · 4.7 **manage default accounts**
- **IG2:** 4.8 uninstall/disable unnecessary services · 4.9 trusted DNS servers · 4.10 device lockout on portable devices (**20** failed attempts laptops, **10** tablets/phones) · 4.11 remote wipe
- **IG3:** 4.12 separate enterprise workspaces on mobile devices

**Why it matters**: Defaults favour compatibility over security; most internal-network findings are configuration.

**Tester angle**: default credentials (Tomcat `tomcat:tomcat`, printers, IPMI) → **4.7**. LLMNR/NBT-NS/mDNS enabled, SMBv1, WebDAV, Print Spooler on DCs → 4.8. SMB signing not required, management over Telnet/HTTP → 4.6 (and 12.6 for network gear). Host firewall off → 4.4/4.5.

#### Control 5: Account Management

**Goal**: Manage the lifecycle of user, admin and service accounts.

- **IG1:** 5.1 account inventory (**quarterly**) · 5.2 **unique passwords**: **8+ characters** for accounts with MFA, **14+** without · 5.3 disable dormant accounts after **45 days** · 5.4 admin privileges only on dedicated admin accounts
- **IG2:** 5.5 service-account inventory (**quarterly**) · 5.6 centralize account management

**Why it matters**: Stolen and guessed credentials are a leading breach vector.

**Tester angle**: password spraying succeeds, or cracked hashes are short or reused → 5.2. Note that **5.2 sets length and uniqueness, not rotation**: CIS doesn't require periodic changes. Old accounts of departed staff still active → 5.3. Daily-use accounts that are Domain Admins → 5.4. Kerberoastable service accounts with crackable passwords, or nobody knows what they're for → 5.2 + 5.5. Local admin password reuse across hosts → 5.2.

#### Control 6: Access Control Management

**Goal**: Grant, revoke and enforce access, including MFA.

- **IG1:** 6.1 access granting process · 6.2 access revoking process (**immediately** on termination or role change) · 6.3 **MFA for externally-exposed apps** · 6.4 **MFA for remote network access** · 6.5 **MFA for administrative access**
- **IG2:** 6.6 inventory of authentication/authorization systems · 6.7 centralize access control (SSO)
- **IG3:** 6.8 role-based access control (**RBAC**)

**Why it matters**: MFA defeats most credential-based attacks; prompt revocation closes former-employee access.

**Tester angle**: VPN, OWA/M365, Citrix or RDP gateway with no MFA → **6.3/6.4**. Admin portals and jump boxes without MFA → 6.5. Over-broad AD ACLs (GenericAll, DCSync rights, ADCS template abuse) → 6.8 (IG3) as the control, with 6.1 for the process gap.

### Controls 7–16: Vulnerabilities, Detection, Defences & Resilience

#### Control 7: Continuous Vulnerability Management

**Goal**: Continuously find and fix vulnerabilities.

- **IG1:** 7.1 vulnerability management process · 7.2 remediation process (**risk-based**, reviewed **monthly**) · 7.3 automated **OS patching** (**monthly**) · 7.4 automated **application patching** (**monthly**)
- **IG2:** 7.5 automated scans of **internal** assets (**quarterly**, authenticated and unauthenticated) · 7.6 automated scans of **externally-exposed** assets (**monthly**) · 7.7 remediate detected vulnerabilities (**monthly**)

**Why it matters**: Known, patchable bugs are the cheapest way in.

**Tester angle**: missing patches with public exploits (EternalBlue, ProxyShell, a KEV-listed CVE) → **7.3/7.4**. Ancient findings the client's own scanner already reported → 7.7. CIS sets cadences, not CVSS-based deadlines: SLAs like "critical in 15 days" come from the client's policy or from PCI DSS, not from CIS.

#### Control 8: Audit Log Management

**Goal**: Collect, alert on, review and retain logs that help detect, understand and recover from an attack.

- **IG1:** 8.1 audit log management process · 8.2 collect audit logs · 8.3 ensure adequate log storage
- **IG2:** 8.4 time synchronization (**≥ 2 time sources**) · 8.5 detailed audit logs · 8.6 DNS query logs · 8.7 URL request logs · 8.8 **command-line audit logs** · 8.9 centralize logs · 8.10 retain logs **≥ 90 days** · 8.11 review logs (**weekly**)
- **IG3:** 8.12 collect service-provider logs

**Why it matters**: Without logs there is no detection and no forensics.

**Tester angle**: a whole engagement went unnoticed. Ask for the logs the client *should* have for your activity: process creation with command lines (4688 + command-line auditing, Sysmon 1, PowerShell 4104) → 8.8; DNS → 8.6; centralized? → 8.9. Clock skew between hosts → 8.4.

#### Control 9: Email and Web Browser Protections

**Goal**: Reduce the attack surface of the two biggest user-facing channels.

- **IG1:** 9.1 only fully supported browsers and email clients · 9.2 **DNS filtering**
- **IG2:** 9.3 network URL filters · 9.4 restrict browser/email extensions · 9.5 **DMARC** · 9.6 block unnecessary file types
- **IG3:** 9.7 email-server anti-malware

**Why it matters**: Phishing remains a leading initial-access vector.

**Tester angle**: domain with no DMARC, or `p=none` (`dig +short TXT _dmarc.example.com`) → 9.5. Phishing payloads (`.iso`, `.lnk`, `.html` smuggling) delivered → 9.6. Callbacks to brand-new domains not blocked → 9.2/9.3.

#### Control 10: Malware Defenses

**Goal**: Prevent or control the installation, spread and execution of malicious code.

- **IG1:** 10.1 anti-malware software · 10.2 automatic signature updates · 10.3 disable autorun/autoplay
- **IG2:** 10.4 auto-scan removable media · 10.5 anti-exploitation features (DEP, ASLR, Defender Exploit Guard, ASR) · 10.6 centrally managed anti-malware · 10.7 **behaviour-based** anti-malware (EDR-class)

**Tester angle**: Defender disabled or excluded on servers → 10.1. Commodity tooling ran without alerts → 10.7. ASR rules off (Office spawning child processes, LSASS credential theft) → 10.5.

#### Control 11: Data Recovery

**Goal**: Be able to restore assets to a trusted pre-incident state.

- **IG1:** 11.1 data recovery process · 11.2 automated backups (**weekly**) · 11.3 protect recovery data (encryption, access control) · 11.4 **isolated** instance of recovery data (offline, cloud or off-site)
- **IG2:** 11.5 test data recovery (**quarterly**)

**Why it matters**: Ransomware operators go after backups first.

**Tester angle**: backup server joined to the production domain, Veeam/backup console reachable with domain creds, backup shares writable from user VLANs → 11.3/11.4.

#### Control 12: Network Infrastructure Management

**Goal**: Track, manage and patch network devices, and build a secure architecture.

- **IG1:** 12.1 network infrastructure kept up to date (**monthly** review)
- **IG2:** 12.2 secure network architecture (segmentation, least privilege) · 12.3 securely manage network infrastructure · 12.4 architecture diagrams · 12.5 centralize network AAA · 12.6 **secure management protocols** (SSH, HTTPS, 802.1X, WPA2-Enterprise) · 12.7 remote devices use VPN + enterprise AAA
- **IG3:** 12.8 dedicated computing resources for all admin work (PAWs)

**Tester angle**: flat network (user VLAN reaches DCs, databases, management interfaces) → **12.2**. Switch/firewall managed over Telnet/HTTP, SNMP `public` → 12.6 (+ 4.7). Unpatched VPN or firewall appliance → 12.1. Admins browsing the web from the same box they administer the domain from → 12.8.

#### Control 13: Network Monitoring and Defense *(no IG1 safeguards)*

**Goal**: Operate the processes and tools to monitor and defend the network.

- **IG2:** 13.1 centralize security event alerting (SIEM) · 13.2 host-based IDS · 13.3 network IDS · 13.4 **traffic filtering between segments** · 13.5 access control for remote assets · 13.6 network traffic flow logs
- **IG3:** 13.7 host IPS · 13.8 network IPS · 13.9 port-level access control (802.1X) · 13.10 application-layer filtering (WAF/proxy) · 13.11 tune alerting thresholds (**monthly**)

**Tester angle**: Responder, a port sweep, or Kerberoasting raised no alert → 13.1/13.3. A rogue laptop got an IP on a wall port → 13.9. Lateral SMB/WinRM allowed between workstations → 13.4.

#### Control 14: Security Awareness and Skills Training

**Goal**: A security-aware workforce.

- **IG1:** 14.1 awareness programme (training **at hire and at least annually**) · 14.2 recognize social engineering · 14.3 authentication best practices · 14.4 data handling · 14.5 causes of unintentional data exposure · 14.6 recognizing and reporting incidents · 14.7 reporting missing security updates · 14.8 dangers of insecure networks
- **IG2:** 14.9 role-specific training

**Tester angle**: phishing campaign click and credential-submission rates, and **how many users reported it** → 14.2/14.6. Passwords in description fields and helpdesk tickets → 14.3/14.4.

#### Control 15: Service Provider Management

**Goal**: Evaluate the service providers that hold sensitive data or run critical systems.

- **IG1:** 15.1 inventory of service providers
- **IG2:** 15.2 service-provider management policy · 15.3 classify providers · 15.4 security requirements in contracts
- **IG3:** 15.5 assess providers (**annually**) · 15.6 monitor providers · 15.7 securely decommission providers

**Tester angle**: MSP or vendor accounts with standing Domain Admin, shared vendor VPN creds, ex-vendor accounts still active → 15.4/15.7 (+ 5.3).

#### Control 16: Application Software Security *(no IG1 safeguards)*

**Goal**: Manage the security lifecycle of in-house, hosted and acquired software.

- **IG2:** 16.1 secure development process · 16.2 process to accept and address vulnerability reports · 16.3 root-cause analysis · 16.4 inventory of third-party components (**monthly**) · 16.5 up-to-date, trusted components · 16.6 severity rating system · 16.7 hardening templates for app infrastructure · 16.8 separate production and non-production · 16.9 train developers in secure coding (**annually**) · 16.10 secure design principles · 16.11 vetted security modules (don't roll your own crypto or auth)
- **IG3:** 16.12 code-level security checks (SAST) · 16.13 application penetration testing · 16.14 threat modeling

**Tester angle**: web app findings (SQLi, IDOR, auth flaws) → 16.10/16.11 for design, 16.12/16.13 for "should have been caught". Vulnerable libraries (Log4j, an old jQuery) → 16.4/16.5. Prod data or secrets in dev/test → 16.8.

### Controls 17–18: Response & Testing

#### Control 17: Incident Response Management

**Goal**: Prepare for, detect and respond quickly to attacks.

- **IG1:** 17.1 designate incident-handling personnel · 17.2 contact information for reporting incidents · 17.3 enterprise process for reporting incidents
- **IG2:** 17.4 incident response process · 17.5 assign key roles · 17.6 communication mechanisms · 17.7 IR exercises (**annually**) · 17.8 post-incident reviews
- **IG3:** 17.9 security incident thresholds

**Tester angle**: when the SOC did spot you, how long did escalation take, and did anyone know whom to call? → 17.3/17.4. Purple-team or assumed-breach exercises are evidence for 17.7.

#### Control 18: Penetration Testing *(no IG1 safeguards)*

**Goal**: Test the effectiveness and resilience of assets by simulating attacker objectives.

- **IG2:** 18.1 penetration testing programme · 18.2 **external** pen tests (**at least annually**) · 18.3 remediate pen test findings
- **IG3:** 18.4 validate security measures (adjust rules and tooling after each test) · 18.5 **internal** pen tests (**at least annually**)

**Tester angle**: your engagement *is* the evidence for 18.2/18.5. Repeat findings from last year's report → 18.3.

---

## Implementation Roadmap

A phased plan that follows the IGs. The usual consulting advice is **"IG1 first, completely"** before spending on IG2/IG3 tooling.

### Phase 1: IG1 essential hygiene (Months 0–3)

- [ ] Asset and software inventories (1.1, 2.1); remove unauthorized/EOL software (2.2, 2.3).
- [ ] MFA on external apps, remote access and admin access (6.3, 6.4, 6.5).
- [ ] Unique passwords (14+ chars without MFA), dedicated admin accounts, disable dormant accounts (5.2–5.4).
- [ ] Change default credentials; host firewalls on; session lock (4.3–4.5, 4.7).
- [ ] Automated OS and application patching, monthly (7.3, 7.4).
- [ ] Anti-malware with auto-updates; autorun off (10.1–10.3).
- [ ] Automated weekly backups with an isolated copy (11.2, 11.4).
- [ ] Collect audit logs with enough storage (8.2, 8.3); DNS filtering (9.2).
- [ ] Awareness training; incident contacts and reporting process (14.x, 17.1–17.3).

### Phase 2: IG2 (Months 3–12)

- [ ] Centralize logs, command-line auditing, 90-day retention, weekly review (8.5–8.11) → SIEM alerting (13.1).
- [ ] Authenticated internal scans quarterly, external monthly, remediation monthly (7.5–7.7).
- [ ] Segmentation and inter-segment filtering; secure management protocols (12.2, 12.6, 13.4).
- [ ] Software allowlisting (2.5, 2.6); behaviour-based anti-malware/EDR; ASR/exploit protection (10.5, 10.7).
- [ ] DMARC, file-type blocking, URL filtering (9.3–9.6).
- [ ] Encrypt sensitive data in transit and at rest (3.10, 3.11); data classification (3.7).
- [ ] IR process, roles and annual exercise (17.4–17.8); quarterly restore tests (11.5).
- [ ] External pen test programme and remediation (18.1–18.3); secure SDLC (16.x).

### Phase 3: IG3 (Year 2+)

- [ ] DLP and sensitive-data access logging (3.13, 3.14).
- [ ] RBAC across systems (6.8); PAWs for admin work (12.8).
- [ ] IPS, 802.1X port control, application-layer filtering (13.7–13.10).
- [ ] Script allowlisting (2.7); SAST, app pen testing, threat modelling (16.12–16.14).
- [ ] Internal pen tests and post-test validation of controls (18.4, 18.5); vendor assessments (15.5–15.7).

---

## CIS Benchmarks — the configuration side

The **CIS Benchmarks** are a separate CIS product: 100+ per-technology hardening guides (Windows Server, Ubuntu, Docker, Kubernetes, AWS, M365…). They're what Safeguard **4.1** ("secure configuration process") points to. Each comes in **Level 1** (baseline, low breakage) and **Level 2** (defence-in-depth, may break things) profiles.

> [!warning] **Benchmark IDs are not Control IDs.** Docker Benchmark **4.1** ("Ensure a user for the container has been created") has nothing to do with CIS Controls **4.1**. In a report, cite benchmark items with their name and version (`CIS Docker Benchmark v1.6.0 §4.1`) and map the overall gap to **CIS Control 4** (4.1 / 4.6 / 4.8).

| Target | Tool | Command |
|---|---|---|
| Container image | [[Tools/Scanning/trivy\|trivy]] | `trivy image --compliance docker-cis-1.6.0 --report summary nginx:alpine` (**ran**: FAIL 4.1 no non-root user, FAIL 4.6 no HEALTHCHECK) |
| Kubernetes cluster | trivy | `trivy k8s --compliance k8s-cis-1.23 --report summary` (also `eks-cis-1.4`, `rke2-cis-1.24`, `k8s-nsa-1.0`, `k8s-pss-restricted-0.1`) |
| Kubernetes node | kube-bench (Aqua) | `kube-bench run --targets node` on the node, or as a Job |
| AWS / Azure / GCP / M365 | prowler, [[Tools/Cloud/ScoutSuite\|ScoutSuite]] | `prowler aws --list-compliance`, then `prowler aws --compliance cis_<version>_aws` |
| Linux host | OpenSCAP + SCAP Security Guide | `oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_cis_level1_server --report r.html ssg-<distro>-ds.xml` (list profiles: `oscap info ssg-<distro>-ds.xml`) |
| Windows host | CIS-CAT Lite (free, from CIS), HardeningKitty | `Invoke-HardeningKitty -Mode Audit -FileFindingList <CIS list>.csv` |

Only the trivy image row was run here. Treat the others as starting points and check `--help` / `--list-compliance` for the current spec names.

---

## CIS Controls Quick Reference

| # | Control | IG1 safeguards | Quick win |
|---|---|---|---|
| 1 | Inventory & Control of Enterprise Assets | 1.1–1.2 | Export the MDM/AD/DHCP device list; reconcile weekly |
| 2 | Inventory & Control of Software Assets | 2.1–2.3 | Software inventory scan; remove EOL software |
| 3 | Data Protection | 3.1–3.6 | Full-disk encryption on laptops; fix open shares |
| 4 | Secure Configuration of Enterprise Assets & Software | 4.1–4.7 | Change default creds; apply CIS Benchmark L1 |
| 5 | Account Management | 5.1–5.4 | 14+ char passwords (no MFA); disable 45-day dormant; separate admin accounts |
| 6 | Access Control Management | 6.1–6.5 | MFA on VPN, email, admin |
| 7 | Continuous Vulnerability Management | 7.1–7.4 | Automated monthly OS + app patching |
| 8 | Audit Log Management | 8.1–8.3 | Turn on logging; enough storage; then centralize (IG2) |
| 9 | Email & Web Browser Protections | 9.1–9.2 | Supported browsers; DNS filtering |
| 10 | Malware Defenses | 10.1–10.3 | AV on everywhere, auto-update, autorun off |
| 11 | Data Recovery | 11.1–11.4 | Weekly automated backups + an isolated copy |
| 12 | Network Infrastructure Management | 12.1 | Patch network gear monthly |
| 13 | Network Monitoring & Defense | — (IG2+) | SIEM alerting; filter between segments |
| 14 | Security Awareness & Skills Training | 14.1–14.8 | Annual training + phishing reporting |
| 15 | Service Provider Management | 15.1 | List every provider that holds data or access |
| 16 | Application Software Security | — (IG2+) | SCA + SAST in CI |
| 17 | Incident Response Management | 17.1–17.3 | Named IR contacts + reporting process |
| 18 | Penetration Testing | — (IG2+) | Annual external pen test; track remediation |

---

## CIS Controls vs. Other Frameworks

| Framework | Focus | Depth | Speed to Value |
|---|---|---|---|
| **CIS Controls** | Tactical; prioritized safeguards | 153 testable safeguards in 3 IGs | Fast (IG1 is achievable in months) |
| **NIST CSF 2.0** | Strategic outcomes (Govern, Identify, Protect, Detect, Respond, Recover) | Categories/subcategories, no fixed controls | Medium (needs a profile and target state) |
| **ISO 27001:2022** | Management system (ISMS) + Annex A (93 controls) | Process + certifiable audit | Slow (certification typically 6–18 months) |
| **NIST SP 800-53 Rev 5** | Federal control catalogue | ~1,000+ controls and enhancements across 20 families | Slow (built for US gov/defense) |

**CIS Controls' advantage**: the fastest path to measurable improvement; specific; free; and officially mapped to the others, so work done for CIS counts toward CSF/ISO/800-53 evidence.

---

## CIS Controls for Penetration Testers

**How to use CIS Controls in pentesting:**

- **Finding mapping**: tag each finding with the specific **Safeguard** (`CIS 5.2`), not just the Control. It's precise, the client can look it up, and their GRC team can trace it to their own framework through CIS's official mappings.
- **Severity framing**: an **IG1** gap ("no MFA on VPN" = 6.4) is a basic-hygiene failure any organization should have closed. An IG3 gap (no DLP = 3.13) is an improvement for a mature organization. Say which it is.
- **Remediation**: quote the safeguard's own concrete numbers: 14-character passwords without MFA, 45-day dormancy, 90-day log retention, monthly patching, quarterly internal scans.
- **Executive summary**: "We found 9 gaps in IG1 safeguards" gives leadership one recognizable number.

### Common findings → Safeguards

| Finding | Safeguard(s) | IG |
|---|---|---|
| Default credentials on an app or device | 4.7 | 1 |
| No MFA on VPN / email / admin portal | 6.4 / 6.3 / 6.5 | 1 |
| Password spray success; short or reused passwords; local admin password reuse | 5.2 | 1 |
| Departed users' accounts still enabled | 5.3, 6.2 | 1 |
| Domain Admins used as daily accounts | 5.4 | 1 |
| Kerberoastable service account with a crackable password | 5.2, 5.5 | 1 / 2 |
| Missing OS or app patches with public exploits | 7.3, 7.4 | 1 |
| End-of-life OS or software | 2.2 | 1 |
| Open shares or buckets exposing sensitive data | 3.3 | 1 |
| Unencrypted laptop disks | 3.6 | 1 |
| Backups reachable or writable from the production domain | 11.3, 11.4 | 1 |
| LLMNR / NBT-NS / SMBv1 / Spooler enabled | 4.8 | 2 |
| SMB signing not required; cleartext management protocols | 4.6, 12.6 | 1 / 2 |
| Flat network; workstation-to-workstation SMB/WinRM | 12.2, 13.4 | 2 |
| No DMARC, or `p=none` | 9.5 | 2 |
| No command-line or PowerShell logging; activity undetected | 8.8, 13.1 | 2 |
| Commodity tools ran without an alert | 10.7, 13.1 | 2 |
| Rogue device got network access from a wall port | 13.9 | 3 |
| Over-privileged AD ACLs / ADCS template abuse | 6.8 (+ 4.1) | 3 |
| Web app injection or auth flaws | 16.10, 16.12, 16.13 | 2 / 3 |
| Vulnerable third-party library | 16.4, 16.5 | 2 |
| Repeat finding from the previous pen test | 18.3 | 2 |

---

## See also

[[NIST-CSF]], [[NIST-SP-800-53]], [[ISO-27001-27002]], [[PCI-DSS-v4]], [[Tools/Scanning/trivy|trivy]] (CIS benchmark compliance scans)  ·  Index: [[_Frameworks and Compliance]]

*Created: 2026-07-17*
*Updated: 2026-12-21*
*Model: claude-opus-5-5*
