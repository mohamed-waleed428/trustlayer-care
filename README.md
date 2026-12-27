# TrustLayer Care

A stolen password should not open your whole business, strangers should
not be able to send email as your domain, and "one small extra thing"
should not quietly become free work. TrustLayer Care is a small portal
that handles all three, wrapped in website care plans a client actually
understands.

Built for Northstar Digital Studio, a fictional web-security and
website-maintenance agency. Demo data only; no real clients or results
are claimed anywhere in this project.

![TrustLayer Care overview](screenshot.png)

## What it does

- **Passwords done right.** Nothing reversible is stored. Passwords are
  kept only as slow salted PBKDF2 hashes with a unique salt per user, so
  two people with the same password store different values and guessing
  is expensive on purpose.
- **Two-factor sign-in (TOTP).** Authenticator-app codes rotate every 30
  seconds and work offline, unlike SMS. Setup shows eight one-time
  backup codes to print and keep offline; each works once, then it is
  dead. Losing the phone without them means losing the account, and the
  setup page says so before it happens.
- **Email security check.** Reads a domain's live SPF, DKIM and DMARC
  DNS records (or records pasted in to test before publishing) and
  reports in plain words: SPF lookup-limit and over-wide ranges, missing
  or revoked DKIM keys, DMARC policy stage and whether reports are
  switched on. A lookup that returns nothing says so instead of
  guessing.
- **Scope and change control.** A written statement of work lists what
  is included and what is excluded. Every change request is classified
  against it: included means revision, excluded or new means a priced
  add-on or parked until after launch, and a tiny favour is goodwill
  only up to a small limit before it gets priced.
- **Care plans clients understand.** Three tiers, Basic Protection,
  Standard Progress, Premium Partnership, sold on outcomes: the store
  stays open, the brand stays trusted, help arrives in hours. The owner
  edits prices from the desk, no developer needed.
- **Monthly assurance report.** Plain English, what was protected, what
  is still to do, open risks, one next step. Only work recorded as done
  is claimed as done, and an extra service is suggested only when a
  found risk justifies it.

## Security habits

Parameterized SQL everywhere, escaped output, a CSRF token on every
state-changing form, HttpOnly + SameSite=Lax session cookie, restrictive
CSP and HSTS headers, and GET requests never change anything.

## Run it

Python 3 standard library only, nothing to install.

```
python3 app.py
```

Open http://127.0.0.1:8000

Demo logins: `owner / trustlayer` and `client / clientdemo`.

## Tests

20 tests cover password hashing and salting, the RFC 6238 TOTP test
vector, drift limits, backup-code single use, SPF/DKIM/DMARC analysis,
scope classification, report honesty and upsell rules.

```
python3 -m pytest tests -q
```

## Honest limits

Live DNS checks use the system resolver; on a network that blocks DNS
the check says the lookup returned nothing and offers pasted records
instead. TOTP stops a stolen password, but a look-alike site can still
relay a code in real time, so the setup page warns about the address
bar. Sessions live in memory in this demo; a real deployment uses a
session store and HTTPS.
