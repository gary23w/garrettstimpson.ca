---
layout: post
title: "The Patch You Skipped in 2022: Seven Old CVEs Land in CISA KEV at Once"
seo_title: "CISA KEV Backfill: CVE-2022-32793, CVE-2022-26771, CVE-2024-3157, CVE-2024-38474, CVE-2024-37152, CVE-2023-45648, CVE-2022-0342"
date: 2026-12-24
author: Garrett Stimpson
permalink: /posts/2026/12/24/kev-backfill-seven-old-cves-2022-2024/
categories: [research, vulnerability]
tags: [cisa-kev, cve-2022-32793, cve-2022-26771, cve-2024-3157, cve-2024-38474, cve-2024-37152, cve-2023-45648, cve-2022-0342, apple, chromium, apache-http-server, apache-tomcat, argocd, zyxel, mod-rewrite, request-smuggling, web-security]
excerpt: "On December 16, 2026, CISA added seven CVEs to its KEV catalog that were published between 2022 and 2024: two Apple GPU and IOSurface kernel bugs, a Chromium sandbox escape, an Apache mod_rewrite substitution flaw, an Argo CD settings leak, a Tomcat trailer-header smuggling bug, and a Zyxel firewall authentication bypass. Five of the seven carried a three-day deadline."
description: "Deep dive into seven older vulnerabilities CISA added to its Known Exploited Vulnerabilities catalog on December 16, 2026: Apple CVE-2022-32793 and CVE-2022-26771, Google Chromium CVE-2024-3157, Apache HTTP Server CVE-2024-38474, Argo CD CVE-2024-37152, Apache Tomcat CVE-2023-45648, and Zyxel CVE-2022-0342, with affected versions, fixes, and what defenders should do."
image: /assets/img/og-card.png
---

Most KEV additions follow a disclosure. A vendor ships a fix, publishes an advisory, and within days or weeks CISA adds the CVE because someone is exploiting it. Then there are days like December 16, 2026, when CISA added **seven** entries whose CVE records were published between May 2022 and July 2024. These are not new bugs. They are old bugs that somebody is using now, which means the patches have been sitting on the shelf for two to four years.

The batch spans Apple, Google, Apache, Argo, and Zyxel, and the deadline structure tells its own story: five of the seven carried a **December 19, 2026** due date, three days after they were added. The Chromium entry got two weeks. Every entry also carries CISA's forensic triage flag under BOD 26-04, meaning the directive expects organizations to check for compromise, not just patch.

## At a Glance

| CVE | Product | Type | CVSS | Published | Added | Due |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [CVE-2022-32793](https://nvd.nist.gov/vuln/detail/CVE-2022-32793) | Apple iOS, iPadOS, macOS, tvOS, watchOS | Out-of-bounds write (CWE-787), GPU Drivers | 7.5 High | 2022-08-24 | 2026-12-16 | 2026-12-19 |
| [CVE-2022-26771](https://nvd.nist.gov/vuln/detail/CVE-2022-26771) | Apple iOS, iPadOS, watchOS, tvOS | Out-of-bounds write (CWE-787), IOSurfaceAccelerator | 7.8 High | 2022-05-26 | 2026-12-16 | 2026-12-19 |
| [CVE-2024-3157](https://nvd.nist.gov/vuln/detail/CVE-2024-3157) | Google Chromium (Chrome, Edge, Opera) | Out-of-bounds write (CWE-787), Compositing | 9.6 Critical | 2024-04-10 | 2026-12-16 | 2026-12-30 |
| [CVE-2024-38474](https://nvd.nist.gov/vuln/detail/CVE-2024-38474) | Apache HTTP Server | Improper encoding/escaping (CWE-116), mod_rewrite | 9.8 Critical | 2024-07-01 | 2026-12-16 | 2026-12-19 |
| [CVE-2024-37152](https://nvd.nist.gov/vuln/detail/CVE-2024-37152) | Argo Project Argo CD | Improper authentication (CWE-287 / CWE-306) | 5.3 Medium | 2024-06-06 | 2026-12-16 | 2026-12-19 |
| [CVE-2023-45648](https://nvd.nist.gov/vuln/detail/CVE-2023-45648) | Apache Tomcat | Improper input validation (CWE-20), HTTP trailer headers | 5.3 Medium | 2023-10-10 | 2026-12-16 | 2026-12-19 |
| [CVE-2022-0342](https://nvd.nist.gov/vuln/detail/CVE-2022-0342) | Zyxel USG/ZyWALL, USG FLEX, ATP, VPN, NSG | Improper authentication (CWE-287), CGI | 9.8 Critical | 2022-03-28 | 2026-12-16 | 2026-12-19 |

## The two Apple kernel bugs

**CVE-2022-32793** is an out-of-bounds write in the GPU Drivers component. Apple's advisory language is terse: "Multiple out-of-bounds write issues were addressed with improved bounds checking." The stated impact is that an app may be able to disclose kernel memory. It is fixed in macOS Monterey 12.5, watchOS 8.7, tvOS 15.6, and iOS and iPadOS 15.6, all released in July 2022.

**CVE-2022-26771** is a memory corruption issue in IOSurfaceAccelerator, addressed with improved state management. The impact is sharper: a malicious application may be able to execute arbitrary code with kernel privileges. Fixed in watchOS 8.6, tvOS 15.5, and iOS and iPadOS 15.5, released in May 2022.

Both are local-privilege bugs in the sense that they start from an app running on the device. That is exactly the kind of flaw that gets used in a chain: a malicious or compromised app, a browser renderer escape, or a watering-hole page that gets code running and then needs to climb to the kernel. The KEV entry does not say which actor is using them or in what chain, and the public record stops at the component and the impact. What it does say is that someone is exploiting them now, against devices that never took the 2022 updates.

The practical problem with old Apple bugs is the long tail of devices that stopped receiving updates. A phone or tablet stuck on iOS 15.4, or a Mac left on Monterey 12.4, cannot be patched to a current release without a hardware upgrade in some cases. For those, the KEV listing is a signal to inventory what is still on the network and decide whether it belongs there.

## The Chromium sandbox escape

**CVE-2024-3157** is an out-of-bounds memory access in Chrome's Compositing component, fixed in Chrome 123.0.6312.122 and published April 10, 2024. The attack precondition matters: a remote attacker who has **already compromised the GPU process** can use specific UI gestures to potentially escape the sandbox. This is the second half of a browser exploit chain, not a standalone drive-by. The GPU process is the part of Chrome that renders graphics, and it is deliberately less trusted than the browser process, so a bug there that crosses into the rest of the system is the step an attacker needs after a renderer compromise.

Because Chromium is the engine under Chrome, Microsoft Edge, Opera, and a long list of embedded browsers, the KEV entry explicitly notes that it "could affect multiple web browsers that utilize Chromium." That is why the due date was December 30 rather than December 19: the fix has to propagate through every downstream browser and every embedded Chromium build, which takes longer than a single vendor's update.

## The Apache HTTP Server mod_rewrite flaw

**CVE-2024-38474** is a substitution encoding issue in `mod_rewrite`, affecting Apache HTTP Server 2.4.59 and earlier, fixed in 2.4.60. The impact is subtle and configuration-dependent: an attacker can execute scripts in directories that the server configuration permits but that are not directly reachable by any URL, or disclose the source of scripts meant to run only as CGI.

The mechanism is in how `mod_rewrite` handles substitution when a `RewriteRule` captures and substitutes a value that contains encoded characters. If a rule passes attacker-controlled input into a substitution without escaping it, the attacker can steer the rewritten path to a location the configuration allows but the URL space does not expose. Apache's own note is important for anyone who patches: "Some RewriteRules that capture and substitute unsafely will now fail unless rewrite flag `UnsafeAllow3F` is specified." That means the fix is not purely transparent. Rules that were relying on the old behavior will break, and the flag exists to let an administrator opt back into the unsafe behavior deliberately. Treat that flag as a temporary measure with a known risk, not a permanent setting.

Exploitability depends entirely on the server's rewrite rules and configuration, which is why this sat unpatched for two years on many systems. A server with no unsafe rewrite rules is not exposed. A server with a rule that passes user input into a substitution is. The KEV addition says someone found at least one of the latter.

## The Argo CD settings leak

**CVE-2024-37152** is an improper authentication flaw in Argo CD, the GitOps continuous delivery tool for Kubernetes. An unauthenticated attacker can reach the `/api/v1/settings` endpoint. The response hides most sensitive settings but exposes `passwordPattern`. The CVSS score is 5.3, the lowest in the batch, and the direct impact is small: the password pattern tells an attacker something about the shape of passwords the instance accepts, which is useful for credential guessing but is not a credential leak by itself.

What makes a 5.3 worth a KEV entry is the context. Argo CD is a deployment control plane. An unauthenticated request that returns configuration detail is a foothold for reconnaissance, and a tool that manages what runs in a Kubernetes cluster is a high-value target for anyone mapping an environment. The affected ranges are 2.9.3 through 2.9.16, 2.10.0 through 2.10.11, and 2.11.0 through 2.11.2. Fixed in 2.9.17, 2.10.12, and 2.11.3.

## The Tomcat trailer-header smuggling bug

**CVE-2023-45648** is an improper input validation issue in how Apache Tomcat parses HTTP trailer headers. A specially crafted, invalid trailer header can cause Tomcat to treat a single request as multiple requests. When Tomcat sits behind a reverse proxy, that discrepancy is HTTP request smuggling: the proxy and the backend disagree about where one request ends and the next begins, and an attacker can slip a request past the proxy's access controls or poison the next user's response.

Affected versions run from 11.0.0-M1 through 11.0.0-M11, 10.1.0-M1 through 10.1.13, 9.0.0-M1 through 9.0.81, and 8.5.0 through 8.5.93. Fixed in 11.0.0-M12, 10.1.14, 9.0.82, and 8.5.94. The score is 5.3, which understates the operational risk: request smuggling is a chain primitive that lets an attacker reach internal endpoints, bypass front-end authentication, or capture another user's session. Tomcat is embedded in a very large number of Java applications and appliances, so the real question is not whether an organization runs Tomcat but whether it knows every place it does.

## The Zyxel firewall authentication bypass

**CVE-2022-0342** is the oldest entry in the batch and the most directly dangerous: an authentication bypass in the CGI program of Zyxel's firewall firmware that lets an unauthenticated remote attacker bypass web authentication and obtain administrative access to the device. CVSS 9.8. Published March 28, 2022.

Affected firmware: USG/ZyWALL 4.20 through 4.70, USG FLEX 4.50 through 5.20, ATP 4.32 through 5.20, VPN 4.30 through 5.20, and NSG V1.20 through V1.33 Patch 4. Zyxel's advisory lists the fixed firmware for each series. A firewall that can be taken over without credentials is a perimeter breach by itself, and one that has been exploitable since 2022 is a standing invitation. Any of these devices still exposed to the internet on old firmware should be treated as compromised until proven otherwise.

## What the batch says together

The pattern across all seven is the same: a fix shipped years ago, a long tail of systems never took it, and an attacker found the tail. CISA's forensic triage requirement is the part to take seriously. Patching closes the door; it does not tell you whether someone walked through it in the two to four years the door was open. For the Apple bugs, that means checking device management for anything below the fixed OS versions. For Chromium, checking browser versions across every managed endpoint and embedded browser. For Apache, auditing `mod_rewrite` rules before and after the upgrade. For Argo CD, checking the `/api/v1/settings` access logs for unauthenticated requests. For Tomcat, reviewing reverse-proxy logs for request-smuggling patterns. For Zyxel, pulling the firmware version off every firewall and treating any that was internet-facing on old firmware as a potential compromise.

## Timeline

Dates are as given by each source. CVE record times are in UTC.

| Date | Event |
| :--- | :--- |
| 2022-03-28 | CVE-2022-0342 published (Zyxel firewall authentication bypass) |
| 2022-05-26 | CVE-2022-26771 published (Apple IOSurfaceAccelerator) |
| 2022-08-24 | CVE-2022-32793 published (Apple GPU Drivers) |
| 2023-10-10 | CVE-2023-45648 published (Apache Tomcat trailer headers) |
| 2024-04-10 | CVE-2024-3157 published (Google Chromium Compositing) |
| 2024-06-06 | CVE-2024-37152 published (Argo CD settings endpoint) |
| 2024-07-01 | CVE-2024-38474 published (Apache HTTP Server mod_rewrite) |
| 2026-12-16 | CISA adds all seven to the KEV catalog; five due 2026-12-19, Chromium due 2026-12-30 |
| 2026-12-24 | This post published |

## Bottom line

Seven CVEs, all published between 2022 and 2024, all now known to be exploited. The fixes exist and have existed for years. The work is not finding a patch; it is finding every system that never applied one, and then checking whether the gap was used. Start with the Zyxel firewalls and the Tomcat instances behind reverse proxies, because those are the two where an unauthenticated attacker gets the most for the least effort. Then work the rest of the list against your inventory.
