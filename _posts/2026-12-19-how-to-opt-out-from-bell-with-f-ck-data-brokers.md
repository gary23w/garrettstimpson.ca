---
layout: post
title: "How to Opt-Out from Bell with f*ck_data_brokers.py"
date: 2026-12-19 10:30:00 -0500
author: Garrett Stimpson
permalink: /posts/2026/12/19/how-to-opt-out-from-bell-with-f-ck-data-brokers/
categories: [privacy, open-source]
tags: [bell, canada, telecom, privacy, opt-out, f-ck-data-brokers, pipeda]
excerpt: "f*ck_data_brokers.py now writes to your phone company. For Bell, that means one email to Bell's privacy office that keeps your account and your service but stops the ad targeting and marketing."
description: "Use the free f*ck_data_brokers.py tool to opt out of Bell's advertising IDs and marketing use of your data, and track Bell's answer."
---

f\*ck_data_brokers.py can now write to your phone company. For Bell, it sends one email from your own mailbox to `privacy@bell.ca`, with the subject line Bell's own privacy page asks for: "Advertising IDs Opt-out".

You keep your account and your service. The letter asks Bell to stop selling and sharing your information, stop using it for targeted ads, and stop marketing to you with your call records or your location.

## What Bell lets you opt out of

Bell spreads its privacy choices over several pages and one phone line, and only one of them works by email. Its page [How we collect and use data](https://www.bell.ca/Security_and_privacy/How_we_collect_and_use_data) says you can opt out of Bell's advertising IDs by writing to `privacy@bell.ca` with the subject line "Advertising IDs Opt-out". That's the email the tool writes for you.

Everything else needs you, signed in or on the phone:

- Tailored marketing can use your browsing, streaming, TV viewing, location, wireless and household calling patterns and app usage. Bell says you're only in it [if you opted in](https://www.bell.ca/tailoredmarketing), and that it isn't a condition of paid service. If you joined, leave at [bell.ca/marketingpreferences](https://www.bell.ca/marketingpreferences).
- For direct mail and telemarketing, call 1 866 310-BELL (2355).
- Email and text offers are switched off at [bell.ca/email-updates](https://www.bell.ca/email-updates).
- Utiq, an ad technology, stays off unless you agreed to it. If you did, withdraw at [consenthub.utiq.com](https://consenthub.utiq.com/).
- To stop sharing among the Bell companies, call 1 866 310-BELL (2355) or use Bell's contact page. Bell's [support page](https://support.bell.ca/billing-and-accounts/policies/how_does_bell_collect_and_protect_your_personal_information) says that change can take up to 30 days to reach its databases.
- To keep your listing information from outside organizations, that support page gives the same number, 1 866 310-BELL (2355), or the contact page again.

Once Bell is set as your carrier, the tool reminds you about the tailored marketing and Utiq switches, with their links.

## What you need

- Python 3.8 or newer. `python --version` tells you which one you have, and [python.org](https://www.python.org/downloads/) has it free.
- An email address. Bell's reply comes back to it.
- The phone number on your Bell account. It goes in the letter so Bell can find your account.

## Step 1: Install the tool

```
pip install fuck-data-brokers
```

After that, type `fuck-data-brokers` wherever this guide says `python fuck_data_brokers.py`. The phone company commands arrived on December 19, 2026, so if you installed before then, update with `pip install -U fuck-data-brokers`.

No pip? Download the ZIP from [GitHub](https://github.com/gary23w/f-ck_data_brokers) (the green **Code** button, then **Download ZIP**), unzip it, open a terminal in that folder and run the commands from there.

## Step 2: Tell it who you are

```
python fuck_data_brokers.py setup
```

Enter your name and email. When it asks where you live, pick **Canada, outside Quebec** or **Quebec**. Outside Quebec, the letter relies on PIPEDA, the federal private-sector privacy law. In Quebec, it relies on Quebec's own private-sector privacy law. City and region are optional.

## Step 3: Say Bell is your carrier

First look at the phone companies the tool knows for where you live:

```
python fuck_data_brokers.py telecom
```

None of them has been written to. A phone company only gets a letter after you say you're with it, so the ordinary `letters` command never writes to Bell. Try `letters --match bell` and it points you to `telecom` instead.

Now name Bell and give the number on your account:

```
python fuck_data_brokers.py telecom Bell --phone "+1 613 555 0100"
```

That number is an example, so use yours. Leave out `--phone` and the tool asks for it; press Enter there to skip it.

The answer looks like this:

```
Bell is yours.
Letter req-76fe908d is written to privacy@bell.ca. It keeps your account and service, and stops the selling, sharing and marketing.
Run "send" to send it from your own mailbox, or open this page:
```

Under it are the steps only you can take for Bell, with links. Note the reference, `req-76fe908d` in this example. It sits in the subject line, and the tool uses it to match Bell's reply to your letter.

With Virgin Plus or Lucky Mobile instead? They're Bell companies with their own privacy addresses. Run `python fuck_data_brokers.py telecom "Virgin Plus"` or `python fuck_data_brokers.py telecom "Lucky Mobile"`.

## Step 4: Read the letter before it goes

It opens with your rights under PIPEDA or Quebec's law. Then it narrows the request, so nobody at Bell can read it as "close my account":

> I am limiting this request. I am, or was, your customer, and I am not asking you to close my account, end my service, or delete what you need to provide it, bill me or meet a legal duty.

After that come the asks. Bell should:

- stop selling and sharing your information;
- stop using it for targeted ads or in any advertising, marketing, analytics or insights program, including one you were placed in by default;
- stop using your call records and location to market to you or anyone else;
- take you off telemarketing, direct mail, marketing email and text lists;
- apply all of this to every line on your account and confirm what changed.

Your name, email, city, region and phone number close it out, "provided only so that you can locate my records".

## Step 5: Send it

The easy way is the `send.html` page the tool printed. The button on Bell's letter opens it in your email app with the address and subject line already filled in. Send it, then tell the tool, so the clock starts:

```
python fuck_data_brokers.py sent all
```

Or let the tool send it with `python fuck_data_brokers.py send`. It knows the servers for Gmail, Yahoo and iCloud, and asks for yours on any other provider. Give it your provider's app password; the tool forgets it when it exits.

Either way, the email goes out from your own mailbox.

## Step 6: Wait for Bell

The letter gives Bell 30 days. Until then, `list` shows it waiting:

```
python fuck_data_brokers.py list
```

When Bell writes back, run `python fuck_data_brokers.py inbox`. It signs in to your mailbox with the same app password, only reads, and only acts on mail from Bell's own domain that names your request. If you'd rather not give it a password, paste Bell's reply into `python fuck_data_brokers.py reply`.

What happens next depends on the answer:

- If Bell confirms the opt-out, you're done. `list` shows **they say opted out**, and nothing more goes to Bell. A data broker that says the same thing still gets pushed for proof of deletion. Bell doesn't, because you asked it to keep your account, and the opt-out was the whole request.
- If Bell asks for something else, like more details or a form, the tool tells you what the reply means and writes an answer for you to send.
- If Bell says nothing for 30 days, run `python fuck_data_brokers.py chase`. It writes one reminder with the same subject line and reference. Put `python fuck_data_brokers.py auto` on a schedule and it does this for you.

## What it won't do

- It won't ask Bell to close your account, end your service or delete what Bell needs to bill you or meet a legal duty.
- It won't sign in to your Bell account or flip the switches that need you. Those are in the list near the top.
- It won't write to any phone company you haven't named as yours.

## Other phone companies

The same command covers 13 carriers. In Canada: Bell, Virgin Plus, Lucky Mobile, Rogers, Telus, Koodo Mobile, Public Mobile, Freedom Mobile and SaskTel. In the United States: AT&T, Cricket Wireless, Frontier and Verizon, along with Visible, Total Wireless, Straight Talk and Verizon's other brands. Run `telecom` with no name to see the ones for where you live.

A few carriers aren't on the list yet because their privacy pages couldn't be read, Videotron, Fizz, Cogeco and T-Mobile among them. The tool names them and says why. If you know one of those privacy pages, [open an issue](https://github.com/gary23w/f-ck_data_brokers/issues) with the link, or come work on the phone company side with us in the [Discord](https://agent.garrettstimpson.ca/discord).
