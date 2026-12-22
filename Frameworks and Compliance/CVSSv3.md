# CVSS v3.1

#CVSS #Scoring #VulnerabilityManagement #Severity

## What is this?

**CVSS v3.1 (Common Vulnerability Scoring System)** — Framework for rating vulnerability severity on a 0–10 scale using Base, Temporal, and Environmental metric groups. This note breaks down each v3.1 metric; see [[CVSSv4]] for the current v4.0 revision. v3.1 (June 2019) is still the version most scanners, bug bounty platforms and NVD entries show, so expect to score in both.

> [!note] **Lab-checked 2026-12-22.** Every score in this note was computed with Red Hat's `cvss` library 3.6 (`uvx --from cvss cvss_calculator`), which implements the FIRST v3.0/v3.1/v4.0 equations. That includes the reference vectors table, the Temporal/Environmental examples, and the v3.0-vs-v3.1 difference. Metric definitions were checked against the FIRST v3.1 specification wording.

---

## Attack Vector (AV)
Describes how the vulnerability is exploited:

- **Physical (P)**: Requires physical interaction with the device (e.g., hands on keyboard or hardware).
- **Local (L)**: The attacker needs local access (console, or a local shell over SSH), **or** relies on a user to do something locally, such as opening a malicious document. A client-side bug triggered by opening a file is `AV:L/UI:R`, not `AV:N`.
- **Adjacent (A)**: Requires access to the same physical or logical network segment (e.g., Bluetooth, Wi-Fi, ARP, L2 broadcast domains, Zigbee, local mesh networks, etc).
- **Network (N)**: Exploitable remotely, across one or more network hops (routed). A service reachable only on an internal network is still `AV:N`. Being internal is an environmental factor (`MAV`), not a base one.

> [!note]
> If access is via SSH but the exploit occurs in the local shell, this is still considered Local.

---

## Attack Complexity (AC)
Describes conditions beyond the attacker's control that must exist for exploitation:

- **Low (L)**: No special conditions required; the attacker can exploit the vulnerability at will.
- **High (H)**: Requires specific conditions or configurations that are not always present.

> [!note]
> AC does not account for the skill level of the attacker—only the presence of conditions outside their control (e.g., timing windows, race conditions, or specific system states).

---

## Privileges Required (PR)
Describes the level of privileges an attacker must have before exploiting the vulnerability:

- **None (N)**: No authentication or privileges required.
- **Low (L)**: Requires basic user privileges or authentication.
- **High (H)**: Requires administrative or elevated privileges.

> [!note]
> This metric assumes the attacker has already obtained the required level of access before attempting the exploit. **PR's weight depends on Scope:** `PR:L` and `PR:H` cost less when `S:C` (0.68 / 0.50) than when `S:U` (0.62 / 0.27). For example, `AV:N/AC:L/PR:L/UI:N/C:H/I:N/A:N` scores 6.5 with `S:U` but 7.7 with `S:C`.

---

## User Interaction (UI)
Describes whether exploitation requires user interaction:

- **None (N)**: Exploitation is fully under the attacker’s control.
- **Required (R)**: Requires user interaction (e.g., clicking a link, opening a file).

> [!note]
> UI refers to the victim's interaction, not the attacker's actions.

---

## Scope (S)
Describes whether the vulnerability affects only the vulnerable component or extends beyond it:

- **Unchanged (U)**: Impact is limited to the vulnerable component and its authority.
- **Changed (C)**: The impact lands on a component governed by a **different security authority** than the vulnerable one. Examples: XSS (the bug is in the web app, the impact is in the victim's browser), SSRF that reaches internal services, VM/container/sandbox escape, one tenant reaching another.

> [!warning] **RCE in a web app is usually `S:U`.** Code running as `www-data` is still running with authority the OS granted to that app, so the vulnerable component and the impacted one share an authority. Getting root afterwards is a *separate* privesc finding with its own score. That's why most unauthenticated RCEs in NVD are **9.8** (`S:U`), not 10.0. Use `S:C` only when the exploit itself crosses a boundary: a hypervisor, a sandbox, a browser, a tenant.

---

## Confidentiality Impact (C)
Measures the impact on the confidentiality of information:

- **None (N)**: No data is disclosed.
- **Low (L)**: Some restricted information is disclosed, but the attacker doesn't control what is obtained, or the amount or kind is limited. No direct, serious loss.
- **High (H)**: Total loss of confidentiality (everything in the component is readable), **or** only some information is obtained but it has a direct, serious impact (an admin password, a private key).

> [!note]
> Only consider unauthorized access to data. Critical data includes anything that could lead to further compromise or legal/regulatory impact.

---

## Integrity Impact (I)
Measures the impact on the trustworthiness and accuracy of data:

- **None (N)**: No modification of data.
- **Low (L)**: Data can be modified, but the attacker doesn't control the consequence, or the amount is limited. No direct, serious impact.
- **High (H)**: Total loss of integrity (the attacker can modify any or all files), **or** a limited modification with a direct, serious consequence (changing another user's password, tampering with audit logs).

> [!note]
> These impacts should be assessed based on the worst-case outcome that is reasonably expected from successful exploitation. Examples of high impact include tampering with logs, altering audit trails, or modifying authentication mechanisms.

---

## Availability Impact (A)
Measures the impact on the availability of the system or data:

- **None (N)**: No impact.
- **Low (L)**: Reduced performance or interrupted availability, but the attacker can't fully deny service to legitimate users.
- **High (H)**: Total loss of availability, either while the attack continues or persisting afterwards; **or** a partial loss with a direct, serious consequence (e.g., blocking new connections to a critical service).

> [!note]
> These impacts should be assessed based on the worst-case outcome that is reasonably expected from successful exploitation.

---

## Temporal Metrics

### Exploit Code Maturity (E)
Reflects the current availability and reliability of exploit code:

- **Not Defined (X)**: No value assigned.
- **High (H)**: Exploit code is widely available and reliable.
- **Functional (F)**: Exploit code exists and works in most situations.
- **Proof-of-Concept (P)**: Demonstration code exists but may not be reliable.
- **Unproven (U)**: No known exploit code.

> [!note]
> This reflects the current availability and reliability of exploit code, not the theoretical exploitability.

### Remediation Level (RL)
How mature/available a fix is — a well-patched bug scores lower:

- **Not Defined (X)**: No value assigned.
- **Unavailable (U)**: No fix exists, or one can't be applied.
- **Workaround (W)**: An unofficial, non-vendor mitigation exists.
- **Temporary Fix (T)**: An official but temporary fix exists (e.g., a vendor hotfix/advisory).
- **Official Fix (O)**: A complete vendor-provided patch is available.

### Report Confidence (RC)
Confidence in the vulnerability's existence and technical details:

- **Not Defined (X)**: No value assigned.
- **Unknown (U)**: Reports exist but root cause is unconfirmed.
- **Reasonable (R)**: Significant detail published, but not full confirmation of root cause.
- **Confirmed (C)**: Confirmed by the vendor or reproduced independently.

> [!note]
> All three Temporal metrics **only lower or hold** the base score (their default `X` = highest severity). Example: the 9.8 RCE with `E:U/RL:O/RC:C` drops to **8.5**. v4.0 dropped RL and RC, keeping only Exploit Maturity — see [[CVSSv4]].

---

## Environmental Metrics

### Confidentiality Requirement (CR), Integrity Requirement (IR), Availability Requirement (AR)
Reflects the importance of each security objective in the operational environment:

- **Low (L)**: Objective has limited importance.
- **Medium (M)**: Objective has moderate importance.
- **High (H)**: Objective is critical to the environment.
- **Not Defined (X)**: No value assigned.

> [!note]
> These values should reflect the importance of each security objective (C/I/A) in the specific operational environment, such as a healthcare or financial system. In v3.1, `X` scores the same as **Medium** (weight 1.0). In v4.0, `X` counts as **High**.

> [!note]
> The modified base metrics (AV, AC, PR, UI, S, C, I, A) in the Environmental section allow you to override the original base values to reflect the specific conditions of your environment. For example, the 9.8 unauthenticated RCE is `AV:N` by definition. If the client's segmentation means only hosts on the same VLAN can reach it, set `MAV:A`, which gives an environmental score of **8.8**. If only a local user could reach it, `MAV:L` gives **8.4**. This customization helps produce a more accurate risk score tailored to your organization's actual exposure and impact.

---

## Scoring & Severity Ratings

| Base Score | Severity |
|---|---|
| 0.0 | None |
| 0.1–3.9 | Low |
| 4.0–6.9 | Medium |
| 7.0–8.9 | High |
| 9.0–10.0 | Critical |

**Example vector — unauthenticated RCE:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → Base **9.8 (Critical)**. The same metrics with `S:C` score 10.0, but that's only justified when the exploit crosses an authority boundary (see Scope).

---

## Reference vectors for common pentest findings

These are starting points, all computed. Adjust each metric to what you actually demonstrated, and **write the vector in the report next to the score**, so the client can see and challenge each choice.

| Finding | Vector (after `CVSS:3.1/`) | Score |
|---|---|---|
| Unauthenticated RCE / default creds on an admin panel with code exec | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 Critical |
| Unauthenticated SQLi, read-only data exposure | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 High |
| SSRF reaching cloud metadata / internal services | `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` | 8.6 High |
| IDOR: authenticated user reads and modifies others' data | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | 8.1 High |
| IDOR: read only | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 Medium |
| Local privilege escalation to root/SYSTEM | `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 7.8 High |
| Unauthenticated DoS | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 7.5 High |
| Reflected XSS (also the usual open-redirect vector) | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 Medium |
| Stored XSS, posting requires login | `AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` | 5.4 Medium |
| CSRF on a sensitive action (change email) | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N` | 6.5 Medium |
| LLMNR/NBT-NS poisoning → hash capture | `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 6.5 Medium |
| Cleartext credentials sniffable on the LAN | `AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` | 5.3 Medium |
| Username enumeration | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 Medium |
| Clickjacking on a state-changing page | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` | 4.3 Medium |
| VM / container escape from a low-priv guest | `AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` | 8.8 High |

> [!tip] **Base score ≠ risk.** FIRST says so explicitly. A 9.8 on an isolated lab box can matter less than a 6.5 IDOR exposing every customer record. Put context in the narrative, or use Environmental metrics, rather than bending base metrics to hit the number you want.

---

## Scoring it yourself

```bash
# CLI (Red Hat's cvss package; no install with uvx)
uvx --from cvss cvss_calculator -v "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"   # 6.1 Medium
uvx --from cvss cvss_calculator -4 -v "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"   # 9.3
uvx --from cvss cvss_calculator -a        # interactive, asks for every metric incl. temporal/environmental
```

```python
from cvss import CVSS3                     # uv run --with cvss python3
c = CVSS3("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
print(c.scores(), c.severities())          # (6.5, 6.5, 6.5) ('Medium', 'Medium', 'Medium')
```

The FIRST web calculator accepts a vector in the URL fragment, which makes a handy link in a report: `https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.

**v3.0 vs v3.1.** The base metrics and weights are the same. v3.1 changed the `Roundup` function (to avoid floating-point errors) and the **environmental** formula when `MS:C`, and clarified the Scope and metric guidance. Base scores match. Some environmental scores don't: of 81 combinations tested, 26 differed (e.g., `AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:H/A:H/CR:L/IR:H/AR:H/MS:C` is 9.9 under 3.0, 10.0 under 3.1). Keep the `CVSS:3.x/` prefix exact.

**NVD vs vendor scores.** NVD and the CNA (often the vendor) frequently disagree on a CVE's score. In a report, quote the one you used and the source, or score it yourself for the client's deployment.

---

## See also

[[CVSSv4]], [[CWE-Top-25]], [[_Pentest Artifacts/_Template/CVSS|CVSS report template]]  ·  Index: [[_Frameworks and Compliance]]

*Created: 2026-07-17*
*Updated: 2026-12-22*
*Model: claude-opus-5-5*
