---
layout: post
title: "Nobody Wrote About This: The Perl Public Suffix Library That Got Wildcards Wrong"
seo_title: "Net::PublicSuffixList Wildcard Bugs (CVE-2026-129977 family), Without the Hype"
date: 2026-12-06
categories: [security, vuln, open-source]
tags: [perl, public-suffix, cve, wildcard, cookies, domain-verification]
excerpt: "Net::PublicSuffixList, the Perl module that decides what a 'real' domain is for cookie and redirect checks, fixed four CVEs in late November 2026. Wildcard rules returned suffixes one label too short, lookups were case-sensitive, and unbounded host depth burned CPU. Nobody wrote it up. If you use this module for security decisions, your checks were silently wrong."
last_modified_at: 2026-12-06
---

The public suffix list is one of those quiet pieces of internet plumbing everybody depends on and nobody reads. It is the file that says `co.uk` is a suffix but `uk` alone is not registrable, that `*.ck` covers every third-level domain under the Cook Islands, and that `github.io` is a shared suffix so `foo.github.io` and `bar.github.io` are different sites. Browsers use it to stop `evil.co.uk` from setting cookies for every `.co.uk` site. Domain-verification code uses it to decide whether `cdn.example.com` belongs to whoever claims `example.com`. When a library that answers those questions gets the answer wrong, the failure is silent: no crash, no log line, just a security check that says yes when it should have said no.

Net::PublicSuffixList is brian d foy's Perl implementation, maintained under the same tree as his other parsing modules. Between November 25 and 26, 2026, he pushed a burst of fixes to it, and NVD assigned four CVEs to what they addressed: CVE-2026-129977, CVE-2026-129978, CVE-2026-129979, and CVE-2026-129980, all fixed in version 0.99_01. As of December 6, 2026, a news search for any of the four CVE numbers returns nothing. No writeups, no vendor bulletins, no coverage of any kind. This post is the first.

## What the module does

You hand `split_host()` a hostname and it hands back the registrable domain and the suffix underneath it:

```perl
my $psl = Net::PublicSuffixList->new;
my $r = $psl->split_host('www.bbc.co.uk');
# $r->{domain} eq 'bbc.co.uk', $r->{suffix} eq 'co.uk'
```

Callers use that answer for cookie scoping, CSRF and redirect allow-lists, subdomain takeover checks, and "is this URL on our domain" validation. That is the context for everything below.

## CVE-2026-129977: wildcards return a suffix one label too short

The Mozilla list encodes wildcard rules like `*.ck`: the suffix is the *third* level (`foo.ck`), not the second. The vulnerable code stripped the `*.` marker at load time and stored the rule as if it were a plain `ck` entry. Then, when you asked about `foo.bar.ck`, the longest match it could find was `ck` itself, so `split_host()` reported the registrable domain as `bar.ck` when the correct answer is `foo.bar.ck`.

That is a real security difference, in the dangerous direction. Suppose your code verifies that a redirect target belongs to the same site, using the suffix to find the domain anchor. Under the old code, `bar.ck` looks like a registrable domain, so anything ending in `bar.ck` is treated as one site. It is not: `foo.bar.ck` and `baz.bar.ck` are separate registrations under the wildcard rule, and the vulnerable library anchored them together. Any cookie, redirect, or verification decision built on that answer conflates domains that the PSL says are unrelated. The fix commit (7b92f6aa) stores wildcard rules with their marker and matches them properly, and adds a dedicated regression test, `t/cve/CVE-2026-129979.t`, covering the family.

## CVE-2026-129978: case-sensitive lookups

The second bug is almost comic in its simplicity: `add_suffix()` stored suffixes exactly as they appeared in the list file (lowercase), but `suffixes_in()` split the *host* you supplied without normalizing its case. DNS is case-insensitive; hostnames arrive from HTTP headers and URLs in whatever casing the sender felt like. Ask about `WWW.BBC.CO.UK` and the lowercase `co.uk` rule never matched, so the lookup fell through and returned no suffix at all. Callers that treat "no suffix found" as "not a public suffix, so it must be a normal domain" get a wrong answer for any mixed-case host. The fix (b64b0034) is three characters of `lc()` in the right places.

## CVE-2026-129979: IDN suffixes

The same wildcard-handling commit also fixed handling of internationalized suffixes, the punycode `xn--` entries that make up a growing share of the list. Hosts and list entries were being compared without consistent normalization, so IDN suffixes could fail to match their own rules. Same failure shape as the case bug: the check silently returns the wrong classification instead of erroring.

## CVE-2026-129980: unbounded host depth

The fourth issue is a resource one. `suffixes_in()` walked every label of the host you gave it, from the shortest candidate to the longest, with no cap. A host with thousands of labels meant thousands of hash lookups per call, and the module does these lookups per request in the deployments that use it. The fix (4f798899) tracks the deepest suffix in the loaded list and caps the walk at that depth. Not a memory-corruption bug, but a cheap denial-of-service lever for anything parsing attacker-supplied hostnames.

## Why this matters more than the CVSS suggests

None of these bugs corrupt memory or execute code, so scoring formulas shrug. But the failure mode is the worst kind for a security library: the wrong answer looks exactly like the right answer. A cookie-scoping bug that over-broadens a domain is a session-fixation and CSRF lever. A redirect validator that anchors on a wildcard as if it were a registrable domain is an open-redirect. And because the module is a dependency of other Perl web and scraping code, the blast radius is whatever those callers protect.

The realistic exposure question is who actually uses this module. It is not the dominant Perl PSL implementation (that would be the separate `Domain::PublicSuffix` line), which is part of why nobody noticed. But obscurity of the dependency is not obscurity of impact: the module is on CPAN, installable by anything, and the sort of code that reaches for it is exactly the sort that makes domain-trust decisions.

## What to do

- If you run Perl code that uses Net::PublicSuffixList for any trust decision, upgrade to 0.99_01 or later. Check your dependency trees: `cpan -D Net::PublicSuffixList` or a grep through `cpanfile.snapshot` / `META.json` files.
- Audit the callers, not just the dependency. If code used `split_host()` results for cookie scope, redirect allow-lists, or domain ownership checks, it was making decisions on wrong anchors while vulnerable. Fixing the library does not retroactively fix decisions already made.
- Prefer comparing against the canonical Mozilla list semantics in tests: wildcard rules mean the suffix is one label deeper than the stored rule, and lookups are case-insensitive.
- If you maintain a parser for the PSL in any language, add the two canonical test hosts to your suite: something under `*.ck` and something in mixed case. This library shipped for years without either.

The patches are small, the tests are in the repo, and the disclosure was clean. What is missing is anybody noticing. Consider this noticed.

## References

- [Net::PublicSuffixList on MetaCPAN](https://metacpan.org/pod/Net::PublicSuffixList)
- [Wildcard/IDN fix commit 7b92f6aa (CVE-2026-129977, CVE-2026-129979)](https://github.com/briandfoy/net-publicsuffixlist/commit/7b92f6aa0de2fecccdb7c9161c3bdc6cbdc80349)
- [Case-insensitivity fix commit b64b0034 (CVE-2026-129978)](https://github.com/briandfoy/net-publicsuffixlist/commit/b64b0034ce1459aae743a15d4edffe5eefd29cd8)
- [Depth cap fix commit 4f798899 (CVE-2026-129980)](https://github.com/briandfoy/net-publicsuffixlist/commit/4f79889956a93d6dabe26ec4ab2d4556f978af40)
- [NVD entries CVE-2026-129977 through CVE-2026-129980](https://nvd.nist.gov/vuln/search/results?query=CVE-2026-129977)
- [The Public Suffix List](https://publicsuffix.org/)
