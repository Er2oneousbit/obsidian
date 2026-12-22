# CVSS v4.0

#CVSS #Scoring #VulnerabilityManagement #Severity

## What is this?

CVSS v4.0 (FIRST, released **1 November 2023**) is the current CVSS version. It adds **Attack Requirements (AT)**, splits User Interaction into **Passive/Active**, replaces Scope with separate **Vulnerable-System** and **Subsequent-System** impacts, trims Temporal down to **Threat (E)**, and adds score-neutral **Supplemental** metrics. Scores come from a lookup over "macrovectors" rather than v3's formula, so v3.1 and v4.0 numbers for the same bug differ. Use it for assessments published or updated after November 2023; many scanners and NVD entries still show v3.1 too (see [[CVSSv3]]).

> [!note] **Lab-checked 2026-12-22.** Every v4.0 score here was computed with Red Hat's `cvss` library 3.6 (`uvx --from cvss cvss_calculator -4`). As a sanity check, the library returns the well-known 9.3 for `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`. The library also confirmed the default handling of `E:X` and `CR/IR/AR:X`, and that the `S` (Safety) value is accepted only in `MSI`/`MSA`.

---

## Base Metrics

### Attack Vector (AV)
Describes how the vulnerability is exploited:

- **Network (N)**: Exploitable remotely, across one or more network hops. "Only reachable internally" is an environmental factor (`MAV`), not a base one.
- **Adjacent (A)**: Requires access to the same physical or logical network segment (e.g., Bluetooth, Wi-Fi, ARP, L2 broadcast domains, Zigbee, local mesh networks, etc).
- **Local (L)**: Requires local access (console, or a local shell over SSH), or relies on a user doing something locally, such as opening a malicious file.
- **Physical (P)**: Requires physical interaction with the device (e.g., hands on keyboard or hardware).

> [!note]
> If access is via SSH but the exploit occurs in the local shell, this is still considered Local.

---

### Attack Complexity (AC)
Describes conditions beyond the attacker's control that must exist for exploitation:

- **Low (L)**: The attacker needn't defeat any security-hardening measure; the exploit works as-is.
- **High (H)**: Success depends on evading/defeating a built-in security mechanism (see the note below).

> [!note]
> **v4.0 redefined AC.** It no longer covers timing/race/system-state (those moved to **AT**). AC:H now means the attack depends on the attacker **evading or defeating a built-in security mechanism** — e.g., defeating ASLR, winning a cryptographic collision, or exfiltrating a target-specific secret/key. If the obstacle is a *deployment condition* (a race window, a MITM position), that's AT:P, not AC:H.

---

### Attack Requirements (AT) — NEW in v4.0
Prerequisite deployment/execution conditions the attack depends on (split out of AC):

- **None (N)**: No specific conditions required.
- **Present (P)**: Exploitation depends on deployment or execution conditions the attacker doesn't control, such as winning a race window or holding a machine-in-the-middle position on the network path.

> [!note] A **non-default configuration** is *not* `AT:P`. CVSS base metrics assume the vulnerable configuration is in place, so score as if the feature is enabled, and note the prerequisite in the finding. Lab: the 9.3 RCE drops only to **9.2** with `AT:P`.

---

### Privileges Required (PR)
Describes the level of privileges an attacker must have before exploiting the vulnerability:

- **None (N)**: No authentication or privileges required.
- **Low (L)**: Requires basic user privileges or authentication.
- **High (H)**: Requires administrative or elevated privileges.

> [!note]
> This metric assumes the attacker has already obtained the required level of access before attempting the exploit.

---

### User Interaction (UI)
Describes whether exploitation requires user interaction. **NEW in v4.0: Three levels instead of two.**

- **None (N)**: Exploitation is fully under the attacker's control; no user action required.
- **Passive (P)**: Limited, *involuntary* interaction: the user does what they normally do and the payload fires. FIRST's examples: browsing a page that renders attacker content (**most stored XSS, CSRF**); running an app that loads a planted binary; using an app over an untrusted network.
- **Active (A)**: Specific, *conscious* interaction the attacker has to get the user to perform. FIRST's examples: importing a file in a particular way; placing files in a directory before running code; **submitting a specific string to a web app (reflected XSS, self-XSS)**; accepting or dismissing a security prompt.

> [!note]
> UI refers to the victim's interaction, not the attacker's actions. v3.1's `UI:R` splits two ways. **Reflected XSS** (the victim must follow a crafted link) is `UI:A`. **Stored XSS** (the victim just views the page) is `UI:P`.

---

> [!warning]
> **v4.0 removed the Scope metric.** Instead of Unchanged/Changed, v4.0 splits impact into two sets: the **Vulnerable System** (VC/VI/VA) and any **Subsequent System(s)** (SC/SI/SA) affected downstream — a more precise way to express what "scope change" tried to capture.

### Impact — Vulnerable System (VC, VI, VA)
Impact on the component that contains the vulnerability. Rate Confidentiality (**VC**), Integrity (**VI**), and Availability (**VA**) each:

- **High (H)**: Total loss (full disclosure, full modification, or full denial).
- **Low (L)**: Partial/limited loss.
- **None (N)**: No impact.

### Impact — Subsequent System (SC, SI, SA)
Impact on **other** systems beyond the vulnerable component — the replacement for "Scope: Changed." Same High/Low/None scale for Confidentiality (**SC**), Integrity (**SI**), Availability (**SA**). Examples:
- **XSS:** the web app is the vulnerable system, but the impact lands in the victim's browser. Score it `VC:N/VI:N/VA:N/SC:L/SI:L/SA:N`.
- **SSRF:** a little impact on the vulnerable app, the real damage on internal services. Score it `VC:L/…/SC:H`.

In the Environmental group only, `MSI` and `MSA` can also be **Safety (S)**: exploitation could injure people. That is the top value. It's rejected in the base `SI`/`SA`.

---

## Threat Metrics

Threat metrics in v4.0 reflect the current state of threats and attack patterns, replacing temporal metrics from v3.

### Exploit Maturity (E)
Reflects the current availability and reliability of exploit code or active exploitation. **v4.0 collapsed v3.1's four levels into three** — don't carry v3.1 values (Unproven/Functional/High) into a v4.0 vector:

- **Not Defined (X)**: No value assigned (default; treated as the highest, **Attacked**, for scoring — so leaving E unset does *not* lower the score).
- **Attacked (A)**: Attacks have been observed in the wild, **or** a functional/reliable exploit or an automation solution is readily available (absorbs v3.1's Functional + High).
- **Proof-of-Concept (P)**: PoC/demonstration code exists but is not known to be weaponized or reliable.
- **Unreported (U)**: No known PoC and no reported attacks (absorbs v3.1's Unproven).

> [!note]
> This reflects the current state of the threat landscape, not theoretical exploitability. Because **X defaults to Attacked**, Exploit Maturity can only ever *lower* a score from the base — set it to `P` or `U` when you have evidence the threat is less mature.

---

## Environmental Metrics

Environmental metrics allow customization of the base score to reflect your organization's specific environment.

### Modified Base Metrics
Override the base metrics if your environment differs from the default assumptions:

- **Modified Attack Vector (MAV)**: Customize AV if your environment has network segmentation or other controls.
- **Modified Attack Complexity (MAC)**: Adjust if built-in security mechanisms make evasion harder/easier than the base assumed.
- **Modified Attack Requirements (MAT)**: Adjust the AT prerequisite if your deployment always/never presents it.
- **Modified Privileges Required (MPR)**: Override if privilege levels differ (e.g., service accounts have higher privileges).
- **Modified User Interaction (MUI)**: Customize if users in your environment are more/less likely to interact.
- **Modified Vulnerable-System impact (MVC/MVI/MVA)** and **Modified Subsequent-System impact (MSC/MSI/MSA)**: Override if impacts differ from base assumptions.

> [!warning]
> There is **no Modified Scope (MS)** in v4.0 — Scope was removed entirely (see above). Likewise the impact overrides are the two v4.0 sets (`MVC/MVI/MVA` + `MSC/MSI/MSA`), **not** v3.1's single `MC/MI/MA`. A v4.0 vector string carrying `MS:` or `MC:` is malformed.

> [!tip]
> A vulnerability is remotely exploitable (`AV:N`) in general, but in the client's environment only hosts on the same segment can reach it. Set `MAV:A` to reflect the actual exposure, and report the result as **CVSS-BE** (Base + Environmental).

---

### Confidentiality Requirement (CR), Integrity Requirement (IR), Availability Requirement (AR)
Reflects the importance of each security objective in the operational environment:

- **Low (L)**: Objective has limited importance in your environment.
- **Medium (M)**: Objective has moderate importance.
- **High (H)**: Objective is critical to your environment (e.g., healthcare systems, financial services).

- **Not Defined (X)**: the default, and **it scores as High**. This differs from v3.1, where `X` = Medium.

> [!note]
> Because `X` = High, **setting requirements can only hold or lower a v4.0 score.** Lab: the 9.3 RCE scores 9.3 with `CR/IR/AR:H` (same as unset), 9.0 with all `M`, and 8.9 with all `L`. In v3.1, `H` raises the score instead. So the advice "set CR:H to reflect a critical system" does nothing in v4.0, while "this is a low-value system, set CR:L" does.

---

## Supplemental Metrics — NEW in v4.0

A dedicated group that conveys extra context but has **zero effect on the numeric score** — consumers apply their own weighting. All default to Not Defined (X). Useful in a report to justify prioritization the base score alone can't express (e.g., a low-score bug on a safety-critical system).

| Metric | Values | What it tells the consumer |
|---|---|---|
| **Safety (S)** | Negligible, Present | Whether exploitation can cause physical harm to people (IEC 61508 tie-in) — key for OT/ICS and medical. |
| **Automatable (AU)** | No, Yes | Can steps 1–4 of the kill chain (recon→exploit) be automated/wormed across many targets? |
| **Recovery (R)** | Automatic, User, Irrecoverable | How the system recovers after exploitation. |
| **Value Density (V)** | Diffuse, Concentrated | Does compromising one target yield resources from few (diffuse) or many/central (concentrated) parties? |
| **Vulnerability Response Effort (RE)** | Low, Moderate, High | How hard remediation/response is for the defender. |
| **Provider Urgency (U)** | Red, Amber, Green, Clear | The supplier's own urgency rating (a standardized channel for vendor advisories). |

---

## Scoring & Severity Ratings

### Base Score to Severity Mapping

| Base Score | Severity | Risk Level |
|---|---|---|
| 0.0 | None | No vulnerability |
| 0.1–3.9 | Low | Minor risk; lower priority for remediation |
| 4.0–6.9 | Medium | Moderate risk; should be remediated in normal cycles |
| 7.0–8.9 | High | Serious risk; prioritize for remediation |
| 9.0–10.0 | Critical | Severe risk; immediate remediation required |

---

## Example Scoring

**Scenario: Unauthenticated SSRF in a web API that reads internal-only services**

- **AV: Network (N)** — remotely exploitable
- **AC: Low (L)** — no security mechanism to defeat
- **AT: None (N)** — no race or MITM position needed
- **PR: None (N)** — no authentication needed
- **UI: None (N)** — no user interaction required
- **VC: Low, VI/VA: None** — the API itself leaks little (an error message, some internal hostnames)
- **SC: High, SI/SA: None** — the attacker reads internal services (cloud metadata credentials, an admin API) that are a *different* system

**Vector: `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:H/SI:N/SA:N`** → **7.7 (High)**

All nine impacts set to High (`VC:H/VI:H/VA:H/SC:H/SI:H/SA:H`) gives 10.0. That's what an SSRF chained to code execution on internal hosts looks like, but don't claim it unless you showed it.

### Reference vectors for common pentest findings

Starting points, all computed. Adjust to what you demonstrated, and write the vector next to the score.

| Finding | Vector (after `CVSS:4.0/`) | v4.0 | v3.1 |
|---|---|---|---|
| Unauthenticated RCE | `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 9.3 | 9.8 |
| Same, needs a race or MITM position | `…/AT:P/…` (rest as above) | 9.2 | 8.1 (AC:H) |
| Unauthenticated SQLi, read-only | `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` | 8.7 | 7.5 |
| Local privesc to root/SYSTEM | `AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 8.5 | 7.8 |
| SSRF → internal service read | `AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:H/SI:N/SA:N` | 7.7 | 8.6 (S:C) |
| IDOR, authenticated read | `AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` | 7.1 | 6.5 |
| CSRF on a sensitive action | `AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N` | 7.1 | 6.5 |
| LLMNR/NBT-NS poisoning → hash capture | `AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` | 7.1 | 6.5 |
| Username enumeration | `AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` | 6.9 | 5.3 |
| Reflected XSS | `AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N` | 5.1 | 6.1 |
| Stored XSS, posting requires login | `AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N` | 5.1 | 5.4 |
| VM / container escape from a low-priv guest | `AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H` | 9.3 | 8.8 |

Note how the versions move: v4.0 rates confidentiality-only and info-leak findings **higher** (enumeration 5.3 → 6.9) and XSS **lower**. Re-score rather than converting; a v3.1 score can't be turned into a v4.0 score.

Scoring it yourself: `uvx --from cvss cvss_calculator -4 -v "CVSS:4.0/…"` (no install). The FIRST calculator also takes the vector in the URL: `https://www.first.org/cvss/calculator/4.0#CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`.

Threat metric effect on the 9.3 RCE: `E:A` (or unset) 9.3 · `E:P` 8.9 · `E:U` 8.1. Report that as **CVSS-BT**.

---

## Key Differences from CVSS v3.1

| Feature | v3.1 | v4.0 | Impact |
|---|---|---|---|
| User Interaction | 2 levels (N, R) | 3 levels (N, P, A) | More granular; passive interactions now distinguishable |
| Attack Requirements | — | **New: AT (None/Present)** | Prerequisite conditions split out of AC |
| Scope | Unchanged/Changed | **Removed** | Replaced by Vulnerable-System (VC/VI/VA) vs Subsequent-System (SC/SI/SA) impacts |
| Impact metrics | C/I/A (one set) | VC/VI/VA + SC/SI/SA (two sets) | Separates impact on the vulnerable system from downstream systems |
| Temporal → Threat | Exploit Maturity, Report Confidence, Remediation Level | Exploit Maturity only | Simplified |
| Supplemental metrics | — | **New** (Safety, Automatable, Recovery, etc.) | Extra context; no effect on the score |
| Nomenclature | Base/Temporal/Env | CVSS-B / BT / BE / BTE | Names reflect which metric groups were scored |
| Scoring Algorithm | Formula (Base, then Temporal/Environmental multipliers) | Macrovector lookup table + interpolation | Scores not directly comparable to v3.1 |
| `X` for CR/IR/AR | = Medium (neutral) | = **High** (worst case) | Requirements can only lower a v4.0 score |
| User Interaction for XSS | `UI:R` | reflected = `UI:A`, stored = `UI:P` | |

> [!note]
> CVSSv4.0 scores are not directly comparable to v3.1 scores. Use the published version when comparing vulnerabilities.

---


## See also

[[CVSSv3]], [[CWE-Top-25]], [[SANS-Top-25]]  ·  Index: [[_Frameworks and Compliance]]

*Created: 2026-07-17*
*Updated: 2026-12-22*
*Model: claude-opus-5-5*
