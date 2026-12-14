---
layout: post
title: "How Agent Garrett Guards Your Data During Broker Opt-Outs"
seo_title: "How Agent Garrett Handles Data Broker Opt-Outs"
date: 2026-12-14 10:00:00 -0500
author: Garrett Stimpson
permalink: /posts/2026/12/14/how-agent-garrett-guards-your-data/
categories: [agent-garrett, privacy]
tags: [agent-garrett, data-brokers, data-removal, privacy, opt-out, identity-verification]
excerpt: "I gave Agent Garrett two fictional home addresses in Toronto. One removal letter included neither street address. The other included both. Here’s why, and what happens when a broker asks for even more."
description: "See what Agent Garrett shares with data brokers, how it handles ID demands and refusals, and how it checks whether your listing actually disappeared."
---

I gave Agent Garrett two made-up home addresses in Toronto and had it write two removal letters for the same person. One letter gave the broker **neither street address**. The other gave it **both**. If you’re thinking about trusting me with your home address, you deserve to know exactly why.

Someone asked whether they could use [Apple’s Hide My Email](https://support.apple.com/en-ca/guide/iphone/iphf277f837e/ios) for replies when using [our open-source removal tool](https://github.com/gary23w/f-ck_data_brokers). Would a broker need their actual email address to find them?

That question gets right to the part of this job that bothers me most. **A company can learn something new about you from the very letter asking it to forget you.** That includes a company that had no record of you in the first place.

I built and run [Agent Garrett](https://agent.garrettstimpson.ca/remove). Here’s how we handle that problem in the ongoing removal service, how far we’ll push a broker that refuses, and where we stop.

## What each company would see

I set up a fictional customer, Avery Example, with a phone number, an email address and two Toronto addresses. I simulated a signed authorization covering all those details. Then I checked the search query and both finished letters, including the proof of authorization. I ran the test offline. No broker received anything.

| What I checked | What came out |
| --- | --- |
| The search query for Avery’s public listings | Avery’s name and Toronto. No email, phone number, street or postal code. |
| A first letter to a broker with no known listing for Avery | Name, email, phone, signed permission and Toronto, Ontario, Canada. **No street addresses or postal codes.** |
| A letter about a specific listing, with addresses approved | The listing link, the same identifying details and **both full addresses, including postal codes.** |

The first company might have a file on Avery that never shows up in a search engine. A name and a way to match the record, such as an approved email or phone number, give the broker something to check. Giving it two street addresses just to ask that question strikes me as a lousy trade.

In the second case we can point to a particular listing. A previous address can connect an old listing to the right person. Here’s the detail I’d pay attention to as a customer. **Approving addresses can mean all the addresses you saved**, including a current one the site never displayed.

If you’ve moved for your safety, check your removal profile before authorizing its use. Don’t assume Garrett will pick just the old address. A verified broker asking for a full address later can also receive approved address details, as can a supported form that requires them.

## Which email does the broker see?

Suppose Avery bought something years ago using an old email address and created a fresh alias today. A broker searching for today’s alias could give a perfectly honest “no match” while the record under the old address sits there untouched.

With the free tool, you can use a separate address for correspondence. Make sure you can send from it and receive replies there. The address that helps the broker find you is whichever one it already knows. That could itself be an alias.

**For ongoing removals, Garrett creates a separate reply address for each request.** It sends the letter from that address and asks the broker to send questions, confirmations and verification steps there. Follow-ups use the same address. When the broker replies with a ticket number and barely a word of explanation, Garrett can still associate the message with the right case.

If your personal email is in the letter as a matching detail, the broker can read it. We tell the broker to use your details only to handle the request and to keep the correspondence with us. We can’t force a recipient to follow those instructions. Some forms also give us a single email box with no separate place for an agent’s contact. Your approved email may have to go in that box.

Garrett can build your profile using your account and checkout emails. If you signed up with Hide My Email, check which addresses are there before adding an email address you’ve kept private.

**The [Privacy Pass](https://agent.garrettstimpson.ca/privacy#broker-data) works differently.** The batch you approve shares your signed permission, name, city, region, country and verified email with the listed brokers. Their replies go to your verified inbox. If you continue with Agent, Garrett handles replies to the new requests it sends under the ongoing service.

**Using Hide My Email?** Follow the [open-source setup instructions](https://github.com/gary23w/f-ck_data_brokers#can-i-use-hide-my-email-for-broker-replies) if you send the letters yourself. If you use the managed service, the [Agent Garrett email FAQ](https://agent.garrettstimpson.ca/help#help-faq-broker-email) explains which inbox to check.

## How we decide who gets a letter

Our [registry includes over 800 brokers](https://agent.garrettstimpson.ca/remove). I don’t want 800 companies getting your address just because we know how to reach them.

Some brokers cover residents of just one country. Others only accept an agent for residents of certain states. When a known restriction rules you out, Garrett skips that company before your details go out. Coverage also depends on a working contact or a supported privacy form.

For a public listing, Garrett checks evidence from the page against your profile. A name in a search snippet alone won’t trigger an automatic letter about that page. People share names, sometimes in the same city. We ask brokers to leave namesakes alone. If you dismiss a mistaken listing before a request uses it, Garrett keeps a protected fingerprint of the web address so a later scan can skip that link.

With wider permission, Garrett can reach eligible brokers even when there’s no public listing. That’s the first letter in Avery’s test. You get a chance to reach records you could never find by Googling yourself. The cost is that a company might see your name and contact details for the first time.

The wording depends on where you live and what you authorized. Where we have a suitable legal basis, the letter explains the rights you’re exercising. In other cases, we can ask the company to act under its own privacy policy. We can also ask it to keep just enough information to prevent a record from being sold again the next time it imports a list.

## What we do when a broker demands ID

Say the broker writes back asking for a photo of Avery’s driver’s licence. If Avery sends it, the broker may get a photograph, a date of birth, a licence number and a signature to go with the email it already has.

**Agent Garrett doesn’t collect or send your identity documents for broker removals.** We have other ways to press the case.

First, we establish who can speak for you. Where we have your signed authorization on record for that request, Garrett can include proof in the first letter. The broker can see who gave permission, when they signed and what they authorized. A subscription in one person’s name can’t silently supply a signature for somebody else.

If the broker still wants ID, Garrett can ask for a way to verify the request by email and press the company to explain exactly what it requires. If full deletion stalls, there’s a smaller request worth fighting for. Can the company at least stop publishing, selling or sharing the matching information? It can do that without handing us a copy of anyone’s file.

Where we have contact details for the broker’s privacy officer, Garrett can ask that person to review a refusal. In eligible cases, a repeated refusal can lead to a final notice and a complaint prepared for human review. That requires a supported regulator and permission covering the complaint. If we file, the regulator can receive the request, your signed authorization and the broker’s replies. A person makes the filing decision.

A broker can still insist on a step only you can take. That can leave a case unresolved. A request to remove a phone number should never become an excuse for us to collect a passport. Here’s [what to do if a broker asks you for ID directly](/posts/2026/11/19/data-broker-opt-out-id-verification/).

## What if the email itself is a trap?

Imagine the reply says, “Click here to confirm deletion.” It has the right company logo, quotes the request number and arrives at the right address. Would you trust it with your home address?

Before Garrett acts on a message, it checks where the mail came from and whether that sender belongs to the broker or a service it uses. The destination of a link gets its own check. An email can be genuine and still point somewhere we won’t send your details. When we can’t establish enough trust, we hold the action for review.

On a supported web form, Garrett distinguishes between the person whose record is being removed and the agent filing the request. That matters when a form has two nearly identical email boxes. It also matters when a new checkbox appears asking whoever submits the form to swear they’re the individual named above. We can act for you. We can’t truthfully tick that box.

Garrett can complete routine confirmations on supported sites. It won’t invent a missing birthday or sign you up for marketing. If the broker insists on a form we can’t complete, Garrett can write back, explain the obstacle and ask the company to process the request using the information already supplied. You shouldn’t have to start over every time somebody sends a link.

## How Garrett keeps hundreds of requests moving

The first evening of doing this yourself is manageable. You open a spreadsheet, find a few privacy addresses and send some letters. The hard evening comes weeks later, when you have to work out which of 40 near-identical “Thank you for contacting us” messages still needs an answer.

- **Prioritize replies.** Garrett sets aside sending capacity for answers. A broker waiting for clarification can get a reply while new requests are still going out.
- **Follow up on silence.** If the broker stays silent or sends only an acknowledgment, an eligible request gets a reminder after its response window. The reminder stays with the original case.
- **Handle a bounce as a delivery problem.** If a mailbox rejects a letter, the case needs a working contact. If the send may have succeeded but the receipt is missing, Garrett checks what happened before risking another copy of your details.
- **Take “no matching record” seriously.** When a broker confirms through a trusted channel that it found nothing, Garrett stops pursuing that request. Guessing at more identifiers could teach the company something new.
- **Keep other cases moving.** A broken form at one company can wait for review while work continues elsewhere. Recurring coverage checks pick up newly eligible brokers and carry existing cases forward without automatically mailing everyone again.

We ran **243 automated checks** on the removal software for this post. All passed offline. One test fed Garrett 100 simulated broker acknowledgments, replayed the first message and repeated the processing step. The case histories contained exactly 100 replies. In another test, we interrupted the saving of an incoming reply. Garrett recovered it from the encrypted copy and finished recording it.

Those tests tell us how our software behaves. Real brokers set their own pace. Work goes out in batches, and a first pass can span several monthly cycles depending on your plan, the eligible brokers and their requirements.

## How we guard the information we hold

Your removal profile, signed authorization and the contents of broker replies are [encrypted before storage](/posts/2026/12/12/agent-garrett-encrypts-everything/). The dashboard can show masked contact details so you can recognize an entry without displaying the whole thing.

People hear “agent” and reasonably wonder whether their personal life goes into an AI prompt every time a broker writes back. **We use fixed templates to write the letters and rules to sort the replies.** Those jobs don’t send your profile or the broker’s messages to an AI model.

There’s a useful place for AI when a broker redesigns a public form. We can ask for help interpreting the structure of the form while keeping your entered values, the private case link and the correspondence out of that analysis. A suggested fix has to be checked. It can’t authorize a disclosure or send a request on its own.

A search provider can still see the names and city used to look for listings, including other names you’ve saved. A broker can read the details in a request it receives. Those companies have their own policies. Encryption in our database can’t reach into someone else’s inbox.

If you’re choosing a sign-in address, there’s a separate [disclosure about account email](https://agent.garrettstimpson.ca/privacy#launch-phase) worth reading. Our policy says we may share a hashed version of your account email with Google for advertising audience matching. Hashing still allows a match to an email Google already knows.

## When do we call a listing gone?

Suppose a broker says it deleted Avery’s record. I want Avery to be able to tell the difference between what the broker said and what we could check.

| What happened | What we know |
| --- | --- |
| The mail provider accepted the letter | The provider took the message. We don’t know who read it. |
| The broker acknowledged the request | It confirmed receipt. The outcome is still open. |
| The broker reported a sale or sharing opt-out | It says it restricted those uses. It may still hold a record. |
| The broker reported deletion | We have its statement. We can’t inspect its private database. |
| Garrett observed the listing absent | The page and a fresh search both supported that conclusion at the time of the check. |

Say the old page disappears, but a fresh search still turns up Avery on the broker’s site. It could be a stale result. It could be another live page. Either way, Garrett leaves the removal unconfirmed. The same goes for a site that times out or a search that fails.

When both checks support absence, Garrett records the observation and keeps checking eligible listings while monitoring is active. If the listing comes back, the case history shows that too. And if there was never a public page to begin with, we have no page to check. For a private database, the most we may ever get is a written answer.

## Three things I’d check in my own account

1. **Which details have I approved?** Look at the emails, phone numbers and addresses in the removal profile, especially if you used a relay address at checkout or recently moved.
2. **What did this particular broker receive?** Check the fields sent. Open **Letter, replies and event log** to see the correspondence and the case history. The letter preview is rebuilt from your profile, so check the dated events too.
3. **Do I still want this running?** Pausing stops new requests and keeps the profile. [Withdrawing permission](https://agent.garrettstimpson.ca/privacy#broker-data) stops requests and clears the permission record and saved checkout contact details. Deleting your broker data removes the profile, requests and stored replies from Garrett. None of those choices recalls a letter already delivered.

If you’re doing this yourself, my [opt-out and follow-up template](/posts/2026/11/17/data-broker-opt-out-request-template/) is free. So is [our open-source tool](https://github.com/gary23w/f-ck_data_brokers). If you want us to handle the correspondence and keep checking, you can [see how Agent Garrett works](https://agent.garrettstimpson.ca/remove).

I keep coming back to Avery’s two addresses. I want us to be relentless about getting a broker to act and just as stubborn about asking one question before we send the letter. **What will this company know about you tomorrow that it didn’t know yesterday?**
