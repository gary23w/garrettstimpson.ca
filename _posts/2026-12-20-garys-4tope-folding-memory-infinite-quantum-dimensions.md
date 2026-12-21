---
layout: post
title: "Gary's 4tope: folding memory into infinite quantum dimensions"
date: 2026-12-20 10:15:00 -0500
author: Garrett Stimpson
permalink: /posts/2026/12/20/garys-4tope-folding-memory-infinite-quantum-dimensions/
categories: [research, ai]
tags: [garys-4tope, agent-garrett, agent-memory, context-management, graph-algorithms, zig]
excerpt: "Since v1.1.23, Gary's 4tope is how a conversation remembers. It folds a conversation of any length into a prompt of fixed size, along as many axes as the conversation has rare words, and gives each memory its place only when a request observes it."
description: "How Gary's 4tope folds a conversation of any length into a fixed-size prompt: rare-word axes, folded time, and a view decided on every request."
robots: noindex, follow
sitemap: false
---

[Source at v1.1.62](https://github.com/gary23w/agent-garrett/tree/v1.1.62/src/worker/chat) · [The October 4tope paper](/posts/2026/10/12/garys-4tope-persistent-conversation/)

In October, Gary's 4tope was a way to cut a long chat without losing its shape. When the working context filled, the engine built a dependency graph of the turn, protected its longest chain of reused results, and laid out a short continuation from where the work stood. [The paper](/posts/2026/10/12/garys-4tope-persistent-conversation/) ended on a question: could the same geometry let one conversation keep going across many context windows?

Four days later, v1.1.23 of the harness (then NL-Veil, now the Agent Garrett desktop app) answered it. The 4tope stopped being something the engine makes at a cut and became the conversation's memory. Every message goes into a store. Every request the model sees is unfolded from the whole of that store. [1]

What that unfolding does comes down to four words: it folds memory into infinite quantum dimensions. Each word is a specific part of the code.

## Infinite: a store with no last turn

The store, `store.zig`, keeps everything: [2]

- **Capture.** Every message of every turn is appended to the conversation's `graph.jsonl` the moment it exists: the ask, each step and its calls, each tool result as the model saw it, and each answer. Each is stamped with its turn and a conversation-wide id.
- **Index.** Each tool result's payload also goes into neuron-db as a document of its own, so the raw output can be searched and read there.
- **Gate.** A result that looks like a credential is stored as a stub and indexed nowhere.

A request is built in three parts: the turn's fixed prefix, one system message holding the 4tope net laid out over the whole store, and the newest two rounds word for word. The net has a byte budget of 4 KB, or a third of the turn's working budget when that is larger. [2] [4]

So the conversation can grow without end while the prompt does not. In the store module's own words, the prompt stays the same size at turn 5 and at turn 5,000. Nothing older is summarized. A message is either near enough to the current step to be laid out, or it is recallable: every line of the net names its node, and the `recall_node` tool returns any node whole. [1] [2]

## Dimensions: every rare word is an axis

The October graph only linked a step to the results of the round just before it. The store adds long-range links, and it builds them from words. [3]

The graph keeps an inverted index of every distinctive token the conversation has used. Each token is its own axis. A message sits wherever its words put it, and two messages that share a rare word are neighbours along that axis, however far apart they are in time. The number of axes is not fixed. Every new distinctive word the conversation uses opens another one.

Rarity is what makes an axis worth following. When a step, an ask or an answer uses a token that at most six earlier messages contain, it links to the newest of those messages, up to eight links per message. A token found in more than six messages links to nothing, because a word half the conversation uses does not point at any part of it. [3]

This is where the name fits best. A four-dimensional polytope cannot be drawn on a page, but its net can: cut it along a spanning tree and lay the pieces flat so that adjacent faces stay adjacent. The source makes the same move. The conversation is the higher-dimensional object. The prompt is its net, cut along the shortest-path tree from the current step, so each chain of derivation lands as one contiguous run of text and no message appears twice. [3]

## Folding: turn 1 next to turn 5,000

A rare-word link costs 1 to cross. That is the same cost as the link from a step to the step just before it. [3]

That one constant folds time. A value found in the first turn and named again in turn 5,000 is a single edge from the current step, exactly as close as the previous step. Distance in the 4tope is dependency, not age. Dijkstra's algorithm runs from the current step over these costs and takes messages in order of distance until the budget is spent.

What gets shown depends on how a message is reached:

- On the critical chain, the longest weighted path back from the current step, a result is shown at length: all the store's graph keeps of it, up to 8 KB.
- Reached through a rare word, a message is shown as the window around that word: 300 bytes before it and 600 after. A fact sixty lines into a tool output comes back as the lines around it, and a test checks exactly that.
- Anything else is a 240-byte excerpt, with its id for recall.

A whole stored conversation is a much bigger graph than one turn. Since October the unfolding builds each message's incoming edges once instead of scanning every edge on every visit. The source comment says the old scan was quadratic in the edges at a whole conversation's size. [3]

## Quantum: a memory's place is decided when it is observed

No message in the store has a fixed place in the prompt.

On every request, `assemble` reads the whole store, rebuilds the graph, and runs the unfolding from wherever the work stands at that moment. Until then, each stored message holds every possibility at once. It might be laid out at length or as an excerpt, as a window around one word, under RULED OUT as a failed route, or left to recall by id. The request is the observation that settles which. [2] [3]

The next request starts from a new step and observes the same store again. Same memory, new observer, new net. The model never sees a summary of the past, only the arrangement of it that its current step calls for.

It all runs on an ordinary CPU. What behaves like a quantum state is a memory's position in the prompt, which exists only relative to the step that asks.

## More conversations, more dimensions

A chat can open sub-chats, and since v1.1.38 (19 November) they work as a family by default. [5] [6]

Each member's 4tope is built from its own store alone. The other members' work rides in a conversation's net as one labelled section, capped at a sixth of the net's budget and never more than 4,096 bytes. Every line in it carries a qualified id such as `s2.n17@1a2b3c4d`: the member's slot, the node, and an epoch hashed from that conversation's first message, so an id taken before a conversation was deleted and recreated is refused instead of naming the new one. `recall_node` resolves any of them. Another member's tool result rides along only when its own store would keep it, so memory echoes and credential-shaped results stay out. [2] [4] [7]

## What has been measured

The v1.1.23 release record describes the check that made the store the default. A scripted run planted facts in the middle of files returned by tools, ran a dozen unrelated turns, then asked about each fact. The store brought every one back into the request, and the old fold-and-carry path brought back none: 5 of 5 against 0 of 5. That run used a stand-in model on real servers. The same record lists what was still unverified at release: a long chat on a real hosted model with the store as the default, and how prompt caching treats a request whose middle changes every round. [1] [4]

The v1.1.38 record says the family defaults are covered by the test suites and have not been measured on a long live session. [6]

Rare-word links match words, not meanings, so a fact restated in different words can be missed by the net. It is still in the store, by id, rather than gone from a summary. The old path is one setting away: `NL_CONTEXT=fold` restores the fold-and-carry behaviour. [4]

## Where to read it

| File (at v1.1.62) | What it holds |
|---|---|
| `src/worker/chat/store.zig` | Capture, the credential gate, neuron-db documents, and the request assembled from the store |
| `src/worker/chat/net.zig` | The graph, rare-word links and their costs, the critical chain, and the unfolding |
| `src/worker/chat/family.zig` | Each family member's 4tope, qualified ids and epochs |
| `src/worker/chat/engine.zig` | The net's budget, the default switch, and which family results may ride along |

## References

1. [v1.1.23 release record: every request is unfolded from the conversation's store](https://github.com/gary23w/agent-garrett/blob/v1.1.23/docs/release/RELEASE-v1.1.23.md).
2. [store.zig at v1.1.62](https://github.com/gary23w/agent-garrett/blob/v1.1.62/src/worker/chat/store.zig): capture, the gate, documents, `assemble`, and the family section's cap.
3. [net.zig at v1.1.62](https://github.com/gary23w/agent-garrett/blob/v1.1.62/src/worker/chat/net.zig): the net as a polytope's net, rare-word links (`linkRare`), traversal costs, the critical chain and the unfolding, with their tests.
4. [engine.zig at v1.1.62](https://github.com/gary23w/agent-garrett/blob/v1.1.62/src/worker/chat/engine.zig): the net's budget, `NL_CONTEXT`, the measured default, and which family results may ride in the net.
5. [v1.1.26 release record: chat families, opt-in](https://github.com/gary23w/agent-garrett/blob/v1.1.26/docs/release/RELEASE-v1.1.26.md).
6. [v1.1.38 release record: chat families on by default](https://github.com/gary23w/agent-garrett/blob/v1.1.38/docs/release/RELEASE-v1.1.38.md).
7. [family.zig at v1.1.62](https://github.com/gary23w/agent-garrett/blob/v1.1.62/src/worker/chat/family.zig): each member's 4tope, qualified ids and epochs.
