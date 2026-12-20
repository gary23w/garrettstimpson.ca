---
layout: post
title: "MiCollab Meltdown: The 15-Flaw Mitel Cluster With Two CVSS 10.0 Bugs and a 72-Hour CISA Deadline"
seo_title: "Mitel MiCollab MISA-2026-0015: Two CVSS 10.0 Command Injection Flaws, 8 CVEs in CISA KEV"
date: 2026-12-20
author: Garrett Stimpson
permalink: /posts/2026/12/20/micollab-misa-2026-0015-nuPoint-command-injection/
categories: [research, vulnerability]
tags: [mitel, micollab, nupoint, cve-2026-155121, cve-2026-155120, cve-2026-146888, misa-2026-0015, command-injection, cisa-kev, rce, voip, telecom]
excerpt: "Mitel's MISA-2026-0015 bundles 15 vulnerabilities in MiCollab and MiVB SVI, including two unauthenticated CVSS 10.0 command injections in NuPoint. CISA added eight of them to its KEV catalog on December 18 with a December 21 deadline."
description: "Deep dive into Mitel MISA-2026-0015: two unauthenticated CVSS 10.0 command injection flaws in MiCollab's NuPoint Unified Messaging, eight CVEs added to CISA KEV with a 72-hour deadline, and what defenders must do now."
image: /assets/img/og-card.png
---

On December 18, 2026, CISA added **eight** Mitel MiCollab vulnerabilities to its Known Exploited Vulnerabilities catalog in a single batch, each with a remediation deadline of **December 21, 2026**. That is a 72-hour window, the shortest the catalog routinely issues, and it is the clearest signal yet that the MiCollab/NuPoint cluster tracked as **MISA-2026-0015** has moved from "patch when convenient" to "patch this weekend."

Two of the flaws carry a CVSS v3.1 base score of **10.0**: unauthenticated, remotely exploitable OS command injection in the NuPoint Unified Messaging (NPM) component. No credentials, no user interaction, no special conditions. An attacker who can reach the web interface can run commands on the appliance.

## At a Glance

| Metric | Value |
| :--- | :--- |
| **Advisory** | Mitel MISA-2026-0015 (rev 3.0, 2026-12-17) |
| **Affected Products** | MiCollab through 10.3 (10.3.0.18); MiVoice Business Solution Virtual Instance (MiVB SVI) through 2.1 (2.1.0.9) |
| **Fixed In** | MiCollab 10.3 HF1 (10.3.0.105); MiVB SVI R2.1.0.9-06 |
| **Vulnerability Count** | 15 (2 Critical 10.0, 6 Critical 9.x, 5 High, 2 Medium) |
| **Worst CVEs** | CVE-2026-155121, CVE-2026-155120 (CVSS 10.0, unauthenticated command injection) |
| **Exploitation Status** | Actively exploited in the wild, December 2026 |
| **CISA KEV** | 8 CVEs added 2026-12-18, due 2026-12-21 |
| **Hardening** | Mitel KB000129466 (service-impacting) |

## The Two 10.0s: NuPoint Unified Messaging

The headline bugs are **CVE-2026-155121** and **CVE-2026-155120**, both in the NuPoint Unified Messaging (NPM) component, both rated 10.0.

**CVE-2026-155121** is an OS command injection in the user and mailbox management functions. The NVD description is blunt: an unauthenticated attacker can execute arbitrary commands "within the context of the system" due to insufficient parameter sanitization. Impact spans confidentiality, integrity, and availability.

**CVE-2026-155120** is the same class of bug, also unauthenticated, also 10.0, in a different NPM parameter path. Impact is rated to integrity and availability.

A third NPM command injection, **CVE-2026-155119** (CVSS 9.8), lives in the user-directory search function. Read those three together and the pattern is unmistakable: the NuPoint web surface passes user-supplied parameters into shell calls without sanitization, in at least three separate code paths. This is not a single missed escape; it is a systemic input-handling failure across the component.

NuPoint is the voicemail and unified messaging tier of MiCollab. It sits on the same appliance as the conferencing stack, frequently exposed to the internet so remote workers can reach voicemail and collaboration from anywhere. That exposure model is exactly what makes an unauthenticated 10.0 in NPM so dangerous.

## The Rest of the Cluster

MISA-2026-0015 is not one bug. It is 15, spread across three components: NuPoint Unified Messaging (NPM), Audio/Web/Video Conferencing (AWV), and the MiCollab Client Service.

### NuPoint Unified Messaging (NPM)

| CVE | CVSS | Class | Auth | Notes |
| :--- | :--- | :--- | :--- | :--- |
| CVE-2026-155121 | 10.0 | Command injection | None | User and mailbox management |
| CVE-2026-155120 | 10.0 | Command injection | None | General parameter sanitization |
| CVE-2026-155119 | 9.8 | Command injection | None | User-directory search |
| CVE-2026-155117 | 7.8 | Untrusted search path | Local, authenticated | Malicious config files, elevated execution |
| CVE-2026-155116 | 7.7 | Improper authentication | None, with prior system knowledge | Voicemail mailbox access |
| CVE-2026-155115 | 5.3 | Arbitrary file upload | None | Insufficient content validation |

### Audio, Web and Video Conferencing (AWV)

| CVE | CVSS | Class | Auth | Notes |
| :--- | :--- | :--- | :--- | :--- |
| CVE-2026-155114 | 9.1 | Command injection | Admin | Improper parameter sanitization |
| CVE-2026-146888 | 9.0 | Command injection | None, with conference ID | Requires prior knowledge of an active conference call identifier |
| CVE-2026-155112 | 8.8 | Command injection | Authenticated | Insufficient parameter sanitization |
| CVE-2026-155111 | 8.1 | Insecure default | None | Insecure web server config allows pre-staged content execution |
| CVE-2026-146857 | 7.2 | SQL injection | Admin | SQLi leading to OS command execution |
| CVE-2026-146859 | 7.2 | Command injection | Admin | Improper handling of user-controlled input |
| CVE-2026-155104 | 6.7 | Command injection | Local admin | Insufficient parameter sanitization |
| CVE-2026-146879 | 6.5 | Hard-coded credentials | None | Embedded service account in AWV |

### MiCollab Client Service

| CVE | CVSS | Class | Auth | Notes |
| :--- | :--- | :--- | :--- | :--- |
| CVE-2026-146868 | 9.9 | Arbitrary file upload | Authenticated | Affects MiCollab and MiVB SVI; code execution as web server |

## Why This Cluster Is Different

Most vendor advisories bundle a handful of bugs found in one audit. MISA-2026-0015 reads differently. The advisory's first issue date is **December 2, 2026**, and it has already been revised to 3.0 on **December 17**. Mitel's language is unusually direct: the company "continues security testing and analysis of MiCollab, and issues identified through this work will be addressed with further security updates as appropriate."

That is a vendor telling you the audit is not finished. The 15 CVEs are what has been found so far, and the hardening script in KB000129466 exists precisely because Mitel cannot promise the patch list is complete.

The exploitation timeline reinforces the urgency. The earlier wave, MISA-2026-0012, put **CVE-2026-133324** and **CVE-2026-133275** into CISA KEV on November 25. The current wave added eight more on December 18. That is two KEV batches against the same product line inside a single month.

## The CISA KEV Batch

Eight MiCollab CVEs were added on December 18, 2026, all with a due date of December 21:

- **CVE-2026-146888** - OS command injection (AWV, unauthenticated with conference ID)
- **CVE-2026-146879** - Hard-coded credentials (AWV)
- **CVE-2026-146868** - Unrestricted file upload (MiCollab Client Service, MiVB SVI)
- **CVE-2026-146859** - OS command injection (AWV, admin)
- **CVE-2026-146857** - SQL injection (AWV, admin)
- **CVE-2026-155117** - Untrusted search path (NPM, local)
- **CVE-2026-155111** - Insecure default (AWV)
- **CVE-2026-155112** - OS command injection (AWV, authenticated)

Notably, the two CVSS 10.0 NuPoint bugs (CVE-2026-155121 and CVE-2026-155120) are **not** in the KEV batch. That does not make them less urgent; it means CISA has confirmed in-the-wild exploitation for the eight listed, while the 10.0s are newly published (December 18) and still being assessed. Treat them as equally critical. An unauthenticated 10.0 in a component that already has confirmed exploitation elsewhere in the same appliance is a patch-now item regardless of catalog status.

## Detection and Mitigation

### 1. Patch to MiCollab 10.3 HF1 (10.3.0.105) or MiVB SVI R2.1.0.9-06

This is the only definitive fix. The HF1 release also includes remediation for the earlier MISA-2026-0012 vulnerabilities, so a single upgrade closes both waves.

### 2. Apply the Hardening Script (KB000129466)

Mitel has published a hardening script and configuration guidance that restricts access to selected interfaces from untrusted networks. Mitel warns this is **service-impacting**: it will break functionality that depends on those interfaces. Evaluate the operational trade-off against your exposure, but for any MiCollab instance reachable from the internet, the trade-off is not close.

### 3. Reduce Internet Exposure

The single highest-value control is to stop exposing the MiCollab/NuPoint web interface to the public internet. Put it behind a VPN or zero-trust gateway, or restrict source IPs at the edge. Every unauthenticated flaw in this cluster requires network reachability to exploit.

### 4. Hunt for Compromise

Look for:

- **Unexpected child processes** spawned by the MiCollab web and NuPoint service accounts (command injection leaves process-tree evidence).
- **New or modified files** in the NuPoint web root and AWV content directories (the file upload and insecure-default flaws).
- **Anomalous voicemail access** or mailbox enumeration (CVE-2026-155116).
- **Conferencing anomalies**: conferences created or scheduled without a matching user action, or access from unexpected source IPs (CVE-2026-146879).
- **Outbound connections** from the appliance to unfamiliar hosts, which would indicate post-exploitation staging.

### 5. Verify the Version

Confirm you are actually on 10.3.0.105 or later, not merely on 10.3.0.18. The version string in the admin interface is the fastest check.

## The Bottom Line

Mitel MiCollab is an enterprise collaboration appliance that organizations expose to the internet so staff can reach voicemail and conferencing from anywhere. In December 2026 it became the subject of a 15-CVE cluster with two unauthenticated CVSS 10.0 command injections, eight confirmed-exploited CVEs in CISA KEV, and a vendor that is still finding more. If you run MiCollab or MiVB SVI, the December 21 KEV deadline is not a suggestion. Patch, harden, and check for signs you were already hit.

---

*Disclaimer: This post is for educational and defensive research purposes only. Unauthorized access to computer systems is illegal.*
