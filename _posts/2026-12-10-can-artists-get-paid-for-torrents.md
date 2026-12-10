---
layout: post
title: "Can artists get paid for torrents?"
author: Garrett Stimpson
date: 2026-12-10 09:30:00 -0500
categories: [tools, p2p]
tags: [torflix, torrents, peer-to-peer, crypto, solana, creators, webrtc, open-source]
excerpt: "Torrents move an enormous amount of film and music, and almost none of it reaches the people who made it. Torflix is my prototype for changing that: a peer to peer streaming app where every member already signs in with a crypto wallet."
description: "Torflix is an open source peer to peer streaming prototype built to bring monetization back to actors and artists, and a look at how a crypto ecosystem can pay creators directly."
---

Hi, I'm Garrett.

I love solving hard problems. It's a pastime of mine. I like to challenge questions and come up with outside of the box answers. The problem in question today: can actors, artists and content creators get paid for torrents?

Torrents are a great way to move data across the web, and they always have been. They make peer to peer sharing possible inside our massive internet networks and connect people in ways an ordinary download never could. Now the issue? Torrents have had their place since the dawn of peer to peer networking, and among many other things, they've been used to trade copyrighted material. I don't think anyone really knows what torrents were meant for anymore, because they've become exactly that: a quick way to download movies, music and TV for free.

I present to you: Torflix. A peer to peer solution built to bring monetization back to actors and artists.

Torflix is a prototype. It runs on Windows, Mac, Linux, Android TV, Google TV, the Raspberry Pi and in a browser.

## What Torflix does today

Torflix looks like any streaming app: rows of films and shows, a page for each title, a Resume button. The difference is where the video comes from. Torflix doesn't host anything. The torrent engine runs on your own device and streams each video from the people sharing it.

To make that feel like streaming rather than downloading, Torflix fetches the pieces right after the spot you're watching first, so playback starts while the rest is still arriving. It drops peers that don't answer within two seconds and dials up to 30 a second until it finds ones that do.

Browsers only speak WebRTC, so a tab can't join a normal torrent swarm on its own. Torflix gets around that two ways. Every Torflix app on a computer is also a WebRTC peer that a tab can stream from, and bridges fetch a video from the regular swarm and pass it to the tab.

## Paying the people who made it

The day I wrote this, the top film on Torflix had over 20,000 people sharing it. None of that audience pays the people who made the film, because a torrent has no way to send money back to anyone.

Every member of Torflix Social already signs in with a Solana wallet, so every viewer in the community has an address that can send money. An artist can have one too. Once both sides have a wallet, paying an artist is a transfer from one address to the other. No bank or payment processor sits in between, and the money arrives in seconds, wherever the artist lives.

Small payments become possible. A card payment carries a fixed fee that would eat a 25 cent tip, which is why nobody tips that little online. A Solana transaction costs a fraction of a cent, so a viewer can send a quarter for a film they just watched and nearly all of it reaches the artist. Paying in a stablecoin like USDC keeps a dollar worth a dollar.

Torflix already groups every copy of a film under one title, whatever each release is called. That means a payment can go to the film itself rather than to whoever uploaded a particular copy. A program on the blockchain can split each payment between the people with a share in the film, the director and the cast, and it does that the same way on every payment. Until the people behind a title connect their wallets, what the title earns can wait for them on chain, ready to pay out when they do.

All of it is public. An artist doesn't have to take anyone's word for what their work earned. They can look up every payment on chain themselves.

## Try it

Torflix is open source. The apps are at [github.com/gary23w/torflix](https://github.com/gary23w/torflix), and the browser version is at [gary23w.github.io/torflix](https://gary23w.github.io/torflix/). If you make films, music or videos and this interests you, I'd like to hear from you.
