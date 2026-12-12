---
layout: post
title: "Agent Garrett Encrypts Everything"
seo_title: "How Agent Garrett Encrypts Your Personal Data"
date: 2026-12-12 07:35:00 -0500
author: Garrett Stimpson
permalink: /posts/2026/12/12/agent-garrett-encrypts-everything/
categories: [agent-garrett]
tags: [agent-garrett, encryption, privacy, security, system-design]
excerpt: "You give Agent Garrett your name, your address and your date of birth so it can get them off the internet. Here is how that information is locked up while we hold it."
description: "How Agent Garrett protects customer data: encrypted in transit, encrypted at rest, and a second layer of AES-256-GCM on the personal details that matter most."
---

To get your information off data broker sites, Agent Garrett has to know what your information is. Your name. Your addresses. Your phone numbers. Your date of birth.

That is exactly the kind of record we exist to take down. So we treat holding it as the most serious thing we do.

**Everything Agent Garrett stores is encrypted. The most personal parts are encrypted twice.**

> **Disclosure:** Agent Garrett is built and run by Garrett Stimpson, who writes and runs this blog.

## Layer one: everything, always

- **In transit.** Every connection to Agent Garrett is HTTPS. A page visit over plain HTTP is sent to HTTPS, and anything that tries to carry data over plain HTTP is refused.
- **At rest.** The database, the stored files and the saved state are all encrypted on disk with AES-256 by Cloudflare, where the service runs.

That is the baseline. Most services stop there.

## Layer two: your personal details

Disk encryption protects a stolen disk. It does not protect a record from someone who gets to read the database.

So before your most personal details are ever written down, Agent Garrett encrypts them itself, with AES-256-GCM and a key that is kept apart from the database. That covers:

- **Your removal profile:** legal name, other names, date of birth, phone numbers, emails and addresses.
- **Your signed authorization** to act for you.
- **What brokers write back,** including the original emails.
- **Signed agreements.**
- **Credentials** for any account you connect.

Each item gets its own random nonce, so the same value never encrypts the same way twice. Stored files are tied to their own location, so a copy moved somewhere else will not open.

Someone who copied the database would find those details as ciphertext.

## What we never hold

- **No passwords.** You sign in with a code sent to your email, a passkey, or an account you already have. There is no password table to steal.
- **No readable keys.** Sign-in sessions and API keys are stored only as one-way hashes. We could not show you your own key again if we wanted to.

## The people running it

Operator access is held to the same bar. An operator key can only be created with a passkey that has been on the account for at least a day, or the owner's own sign-in. A code sent by email is not enough. Every key expires, and the account is told by email the moment one is made.

## Why this much

A service that removes your data from the internet cannot become one more place it leaks from. We built Agent Garrett assuming someone will try.

The [privacy policy](https://agent.garrettstimpson.ca/privacy) lists exactly what is kept, and you can erase your account yourself at any time.
