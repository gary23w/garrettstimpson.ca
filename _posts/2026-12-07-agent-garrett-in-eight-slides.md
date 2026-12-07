---
layout: post
title: "Agent Garrett in Eight Slides: Everything Inside It, Explained"
seo_title: "Agent Garrett in Eight Slides: How the Whole System Works"
date: 2026-12-07 08:00:00 -0500
author: Garrett Stimpson
permalink: /posts/2026/12/07/agent-garrett-in-eight-slides/
categories: [agent-garrett]
tags: [agent-garrett, system-design, cloudflare, ai-agents, sentinels, self-improvement]
excerpt: "All of Agent Garrett in eight short slides: the serverless Cloudflare platform, the code inside it, its security layers, the intrusion toolkit, the AI harness, self-improvement and Sentinels."
description: "A short animated tour of Agent Garrett: serverless on Cloudflare, a private Linux machine per customer, layered security, an intrusion toolkit, an AI harness, self-improvement and open-source Sentinels."
---

Agent Garrett is an AI security agent that works for you around the clock. It gets you off data broker sites, monitors your identity, checks scams and phishing with you, watches your website and filters dangerous domains. Sentinels, its open-source sibling, guards your computers.

Here is the whole system in eight slides. Each one fits on a screen.

> **Disclosure:** Agent Garrett is built and run by Garrett Stimpson, who writes and runs this blog.

## 1. The whole system on one page

![Animated architecture of Agent Garrett, serverless on Cloudflare. People reach it through the dashboard app, phone alerts, their own AI over MCP, or their own computers running the Sentinels agent. Every request passes one edge Worker that checks the sign-in or key. Behind it sits one small Durable Object for each chat, guarded website, scam case, identity check, Sentinel hub and job ledger. D1 keeps records, R2 keeps evidence, Queues pace mail and Workers AI does the reasoning. Private services with no public address include a private Debian Linux machine per customer running the Go agent engine, an isolated browser, a broker portal worker, a Tor collector, a toolbox, a file lab and a forensics VM.](/assets/figures/agent-garrett-tour-architecture.svg){: width="720" height="668" loading="lazy"}

*The moving dashes show which way requests travel. The tags show the language each part is written in.*

Everything runs serverless on Cloudflare's network. There is no server to patch, and nothing sits idle waiting for traffic.

- **One gate.** Every request lands on one edge Worker that checks your sign-in or key. Your credential alone decides what a request can reach, so text written by an AI model can't point a call at someone else's account.
- **One small actor per thing.** Each chat, guarded website, scam case and identity check gets its own Durable Object: a tiny program with its own storage and its own alarm clock. That is why work keeps moving with your browser closed.
- **The shared platform.** D1 keeps account records, R2 keeps evidence, Queues pace outgoing mail and Workers AI does the reasoning.
- **Private services.** The heavy tools have no public address at all. Only Garrett's own Workers can reach them.

## 2. What code runs inside

- **JavaScript** at the edge: the gate, the actors, the scheduler and the dashboard.
- **Go** inside your own private Linux machine. Every Agent account gets a Debian container with its own database and browser, driven by Tater Tot, Garrett's agent engine.
- **Python** starts that machine, holds its database key and runs the investigation toolbox.
- **Rust**, compiled to WebAssembly, takes suspicious files apart and powers Garrett's long-term memory. Native Rust runs on your computers as Sentinels.

## 3. Security, layer by layer

A security service holds the very information you want protected, so it is built in layers:

- Your credential picks your workspace, and nothing else can.
- Each workspace has its own container, database, runtime credential and private storage.
- You sign in with a passkey. API keys are stored only as fingerprints.
- Your profile is encrypted at rest.
- No tool runs on your machine without a short-lived signed grant.
- Every tool call leaves a hash-chained receipt you can open and export.
- Suspicious files are analyzed without ever being run.

## 4. The intrusion toolkit

When something looks wrong, Garrett can investigate it from chat. The security toolkit spans nine families: threat intel, OSINT, people, recon, dark web, search, forensics, malware and crypto.

Access comes in two tiers:

- **Standard**, on every account: threat intel, OSINT, forensics, malware and crypto tools, plus all of Garrett's automatic protection.
- **Advanced**, granted on application with a signed agreement: people lookups, the dark web, origin and subdomain discovery, typosquat hunting and search dorks, plus direct use of your private machine and your own long-running investigations.

## 5. The AI harness

![Animated diagram of two stacked loops. The harness, how Garrett works a task: plan the steps, act with one tool at a time, check against evidence, critique the step, remember what worked. Self-improvement, how the platform works on itself: watch platform health as counts with no names, pick one gap, try a fix to its own rules, test it in a locked sandbox, then keep or undo it by measurement. Guard rails: it changes only its own rules and engine, shared changes wait for a person to release them, and it works under a daily spending cap.](/assets/figures/agent-garrett-tour-loops.svg){: width="720" height="470" loading="lazy"}

*The inner loop does the work. The outer loop improves the inner one.*

The harness is the set of rules every model call runs inside. It works on three levels at once:

- **Where it runs:** at the edge for chat, inside your private machine for long tasks, and in the installed app on your device for checks there.
- **What it may touch:** only your workspace, only the tools your tier allows, and nothing on your machine without a signed grant.
- **How it checks itself:** plan the steps, act with one tool at a time, check the result against evidence, critique it, and remember what worked. A claim without evidence doesn't count as done.

## 6. Recursive self-improvement

The outer loop in the same figure works on Garrett itself.

It watches the platform's health as plain counts, with no names, addresses or reports in view. It picks one gap at a time, such as stalled work or a failing check, and tries a fix to its own rules or its own engine. Engine changes are built offline in a locked sandbox, run against a regression suite the loop can't edit, and rolled back if health checks fail. Anything that would touch the shared platform waits as a draft until a person releases it, and the whole loop works under a daily spending cap.

So Garrett can work on its own weak spots, but it can't rewrite the parts that keep you safe.

## 7. Sentinels, the machine guard

![Animated diagram: an AI agent breaks in through a web app, starts a shell and fires commands at machine pace. The Sentinel on that machine spots three marks of an AI agent (many different commands seconds apart, retries that are near-copies of the last command, and sub-agents starting the same command at the same moment) and ends the program on the machine. Four modes: kill (default), pause, decide with a model, or report only.](/assets/figures/agent-garrett-tour-sentinels.svg){: width="720" height="460" loading="lazy"}

Sentinels is Garrett's guard for servers and workstations: one program per machine on Linux, macOS or Windows. The agent is [open source](https://github.com/gary23w/sentinels) under the MIT license, so you can read exactly what runs on your machine.

It was built for the break-ins AI makes possible. An AI agent that gets in still has to run commands, and the way it runs them gives it away: commands at machine pace, retries with small changes, sub-agents repeating each other. When that starts under a web server, or in a shell that a document or browser opened, Sentinels ends it on the machine. The default mode doesn't wait on a model.

## 8. Sentinels in Agent Garrett, inside and outside the cloud

![Animated diagram of Sentinels in Agent Garrett. Outside the cloud, machines on any network (a laptop on hotel Wi-Fi, a home desktop, an office server, a cloud VPS) each run the Sentinel agent, keep watching on their own and report out over HTTPS. Inside the cloud, each account has its own private Sentinel service on Cloudflare with two AI checks that must both agree before a program is stopped, a deciding check that never reads text from the device, plain-language case reviews, memory shared across the account's machines, a coverage map that finds unwatched machines, and checked installs with signed updates. In the animation the office server raises a case, both checks agree, the stop rides back on the next report, the program is ended, and the owner gets a phone alert with buttons to stop it for good, let it continue, or mark it as theirs.](/assets/figures/agent-garrett-tour-sentinel-cloud.svg){: width="720" height="488" loading="lazy"}

*One loop of the animation: the office server raises a case, both AI checks agree, the stop rides back on the next report, and you get the alert.*

On its own, the free version guards one machine, or a fleet that reports to a hub you run yourself, usually on your own network. Connect the same agent to Agent Garrett and it goes much further.

**Outside the cloud, on every machine.** Each machine still judges what it sees and acts on the spot. A laptop on hotel Wi-Fi, a desktop at home, an office server or a VPS with any provider keeps watching when its connection drops, and reconnects by itself. The agent only connects out, over HTTPS. Nothing on the machine listens to the internet, and you never open a port.

**Inside the cloud, your own Sentinel service.** Every account gets its own private copy of the Sentinels service on Cloudflare's network, with its own database and keys. Your machines reach it from any network, and there is no hub for you to run or keep online. Inside it:

- **Two AI checks before anything is ended.** With Sentinel AI, a machine in decide mode freezes a hostile program and asks the cloud. The program is ended only if an AI review says to end it with high confidence and a separate classifier agrees. If either one hesitates, fails or answers late, the program stays frozen for you.
- **It can't be talked out of it.** The deciding checks see only the service's own account of what happened, never text from the machine, so an intruder can't write its way free. No model can ever release a frozen program.
- **Case reviews in plain language.** Each case gets a short write-up: what happened, the likely technique and what to do next. Sentinel AI reviews have no daily cap.
- **Memory across your machines.** What one machine learns protects the others, and Sentinel learns from every case you confirm or dismiss.
- **A coverage map.** See what each machine can see, where its view is partial, and which machines on your network talk to yours with no Sentinel on them.
- **Alerts where you are.** Cases reach your phone, and your email if you turn that on. Answer from the app: stop it for good, let it continue, or mark it as yours.
- **Safer installs.** The install command comes from your dashboard with a key that expires in an hour, and you set the most any machine installed with it may do. The installer checks the release against a checksum Agent Garrett holds, and from then on the agent installs only signed updates.

It all lives in the same account as your data removal, identity monitoring and website watch. Erase the account and your Sentinel service, its cases and its learning go with it. Sentinel AI is $9.99 a month with the Agent plan included.

## Try it

- [Search your name or email for free](https://agent.garrettstimpson.ca/scan)
- [Start the 72-hour Privacy Pass](https://agent.garrettstimpson.ca/trial)
- [Protect your machines with Sentinel AI](https://agent.garrettstimpson.ca/apocalypse)
- [Read the open-source agent](https://github.com/gary23w/sentinels)
- For prices and the full removal pipeline, read the [Agent Garrett review](/posts/2026/11/30/agent-garrett-review/).

*This tour describes Agent Garrett and Sentinels as they run on 7 December 2026.*
