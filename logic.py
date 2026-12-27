"""TrustLayer Care rules: passwords, TOTP, email DNS checks, scope, plans.

Each section follows one of the five lessons the project was built from.
Nothing here invents a result: a check that did not run says so.
"""

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time

# ---------------------------------------------------------------- passwords
# Lesson 1: never store the password, never store anything reversible.
# A slow salted hash is the stored value; a unique salt per user means two
# people with the same password still get different stored values, and the
# work factor makes guessing expensive on purpose.

WORK_FACTOR = 240_000  # PBKDF2 rounds; raise as hardware gets faster


def hash_password(password, rounds=WORK_FACTOR):
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    return "pbkdf2$%d$%s$%s" % (
        rounds,
        base64.b64encode(salt).decode(),
        base64.b64encode(digest).decode(),
    )


def verify_password(password, stored):
    try:
        _, rounds, salt_b64, digest_b64 = stored.split("$")
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
    except (ValueError, AttributeError):
        return False
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, int(rounds))
    return hmac.compare_digest(actual, expected)


# --------------------------------------------------------------------- TOTP
# Lesson 2: a shared secret plus the clock. Codes rotate every 30 seconds
# and work with no network at all, unlike SMS. One step of drift either way
# is accepted because phone clocks are close, not perfect.

TOTP_STEP = 30


def new_totp_secret():
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def totp_code(secret, at_time=None):
    counter = int((time.time() if at_time is None else at_time) // TOTP_STEP)
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (number % 1_000_000)


def verify_totp(secret, code, at_time=None):
    now = time.time() if at_time is None else at_time
    code = (code or "").strip()
    return any(
        hmac.compare_digest(totp_code(secret, now + drift * TOTP_STEP), code)
        for drift in (-1, 0, 1)
    )


def provisioning_uri(secret, account, issuer="TrustLayer Care"):
    return ("otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=6&period=30"
            % (issuer.replace(" ", "%20"), account, secret,
               issuer.replace(" ", "%20")))


# Backup codes: shown once, stored hashed, each works exactly once. Losing
# the phone without these means losing the account, so the owner is told
# to print them at setup time, not after the phone is gone.

def new_backup_codes(count=8):
    return ["%s-%s" % (secrets.token_hex(2), secrets.token_hex(2))
            for _ in range(count)]


def hash_backup_code(code):
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()


# ------------------------------------------------------- email DNS checking
# Lesson 3: SPF is the guest list of servers allowed to send for a domain,
# DKIM is a signature over the content that survives forwarding, DMARC says
# what receivers should do when both fail. The analyzer reads the records
# it is given and reports only what they actually say.

SPF_LOOKUP_LIMIT = 10
LOOKUP_MECHANISMS = ("include:", "a", "mx", "ptr", "exists:", "redirect=")


def analyze_spf(record):
    findings = []
    if not record:
        return [("bad", "No SPF record found. Anyone can claim to send "
                        "as this domain.")]
    if not record.lower().startswith("v=spf1"):
        return [("bad", "The TXT record does not start with v=spf1, so "
                        "receivers ignore it as SPF.")]
    parts = record.split()
    lookups = sum(1 for p in parts
                  if p.lstrip("+-~?").split(":")[0].lower() in
                  ("include", "a", "mx", "ptr", "exists", "redirect"))
    if lookups > SPF_LOOKUP_LIMIT:
        findings.append(("bad",
                         "%d DNS lookups in the record; over the limit of "
                         "%d the whole SPF check fails silently."
                         % (lookups, SPF_LOOKUP_LIMIT)))
    elif lookups >= 8:
        findings.append(("warn",
                         "%d DNS lookups, close to the limit of %d. One "
                         "more provider can break it."
                         % (lookups, SPF_LOOKUP_LIMIT)))
    else:
        findings.append(("ok", "%d DNS lookups, inside the limit of %d."
                         % (lookups, SPF_LOOKUP_LIMIT)))
    for part in parts:
        low = part.lower()
        if low.startswith(("ip4:", "ip6:")) and "/" in part:
            bits = int(part.rsplit("/", 1)[1])
            if (low.startswith("ip4:") and bits < 24) or \
               (low.startswith("ip6:") and bits < 48):
                findings.append(("warn",
                                 "%s trusts a large address range. "
                                 "Whitelist only servers you control, not "
                                 "a whole data centre." % part))
        if low in ("+all", "all"):
            findings.append(("bad", "'+all' allows every server on the "
                                    "internet to send as this domain."))
        if low == "~all":
            findings.append(("warn", "'~all' is softfail: receivers may "
                                     "still accept unauthorised senders. "
                                     "'-all' is the firm setting once "
                                     "every real sender is listed."))
        if low == "-all":
            findings.append(("ok", "'-all' firmly rejects senders that "
                                   "are not on the list."))
    findings.append(("note", "Forwarded mail breaks SPF because the "
                             "forwarding server is not on the list. That "
                             "is what DKIM is for."))
    return findings


def analyze_dkim(record, selector):
    if not record:
        return [("bad", "No DKIM record at selector '%s'. Mail cannot be "
                        "signed, so forwarded mail has nothing left to "
                        "prove it is genuine." % selector)]
    if "v=dkim1" not in record.lower():
        return [("warn", "A record exists at '%s' but does not declare "
                         "v=DKIM1." % selector)]
    if "p=" not in record.lower() or record.lower().split("p=", 1)[1].strip(" ;") == "":
        return [("bad", "The DKIM key at '%s' is empty or revoked, so "
                        "signatures cannot be verified." % selector)]
    return [("ok", "DKIM key published at selector '%s'. Signed mail "
                   "proves its content was not tampered with, even after "
                   "forwarding." % selector)]


def analyze_dmarc(record):
    if not record:
        return [("bad", "No DMARC record. Receivers decide for themselves "
                        "what to do with forged mail, and you get no "
                        "reports about who sends as your domain.")]
    tags = {}
    for chunk in record.split(";"):
        if "=" in chunk:
            key, value = chunk.split("=", 1)
            tags[key.strip().lower()] = value.strip().lower()
    if tags.get("v") != "dmarc1":
        return [("bad", "The record does not start with v=DMARC1.")]
    findings = []
    policy = tags.get("p", "none")
    if policy == "none":
        findings.append(("warn", "Policy is p=none: monitoring only, "
                                 "forged mail is still delivered. Fine as "
                                 "a first stage, then move to quarantine "
                                 "and finally reject."))
    elif policy == "quarantine":
        findings.append(("ok", "Policy is p=quarantine: failing mail "
                               "goes to spam. The next stage is reject "
                               "once reports show only real senders."))
    elif policy == "reject":
        findings.append(("ok", "Policy is p=reject: forged mail is "
                               "blocked outright."))
    else:
        findings.append(("warn", "Unknown policy p=%s." % policy))
    if "rua" in tags:
        findings.append(("ok", "Aggregate reports go to %s, so you can "
                               "see who sends as this domain." % tags["rua"]))
    else:
        findings.append(("warn", "No rua address: no daily reports, so "
                                 "abuse of the domain stays invisible."))
    return findings


def email_verdict(spf, dkim, dmarc):
    """One plain sentence. Bad anywhere means work to do, said plainly."""
    levels = [level for level, _ in spf + dkim + dmarc]
    if "bad" in levels:
        return "Gaps found: forged mail can still pass as this domain."
    if "warn" in levels:
        return "Mostly protected, with warnings worth fixing."
    return "SPF, DKIM and DMARC are all in place and firm."


# -------------------------------------------------------------------- scope
# Lesson 4: the written statement of work is the shared standard. A request
# inside it is a revision; a request outside it is new work with two honest
# options, after launch or as a priced add-on. A tiny favour now and then
# is goodwill, and the requests clients keep making become add-ons priced
# up front instead of creeping in free.

GOODWILL_LIMIT = 2  # small free extras per project before they get priced


def classify_request(text, scope_items, goodwill_used):
    """scope_items: list of (title, included) from the statement of work."""
    words = set(re.findall(r"[a-z]{4,}", text.lower()))
    for title, included in scope_items:
        title_words = set(re.findall(r"[a-z]{4,}", title.lower()))
        if words & title_words:
            if included:
                return ("revision",
                        "Covered by the statement of work ('%s'). This is "
                        "a revision, not new work." % title)
            return ("add-on",
                    "'%s' is listed as excluded in the statement of work. "
                    "It can be added as a priced add-on, or scheduled "
                    "after launch." % title)
    if goodwill_used < GOODWILL_LIMIT and len(text) <= 90:
        return ("goodwill",
                "Not in the statement of work, but small. Done once as "
                "goodwill; the same kind of request again gets priced.")
    return ("add-on",
            "Not in the statement of work. Two options: add it now as a "
            "priced add-on, or park it until after launch. New work is "
            "not a revision, so it is quoted before it is done.")


# -------------------------------------------------------------------- plans
# Lesson 5: clients buy outcomes, not updates. Every technical task is
# translated into what it protects, tiers run protection / progress /
# partnership, and the monthly report says in plain words what was kept
# safe and what happens next. Upsells only where a real risk justifies one.

DEFAULT_PLANS = [
    ("Basic Protection", 49,
     "Your site stays online and trusted",
     ["Updates applied so checkout and forms keep working",
      "Weekly off-site backups, restore tested",
      "Security scans so no hacked-page warning reaches customers",
      "Uptime checks so customers can always reach you"]),
    ("Standard Progress", 99,
     "Protection, plus the site keeps improving",
     ["Everything in Basic Protection",
      "Speed checks so pages load fast and rank better",
      "Small fixes handled proactively, no chasing needed",
      "Monthly plain-English report: what was protected, what is next"]),
    ("Premium Partnership", 199,
     "A partner watching the whole online side",
     ["Everything in Standard Progress",
      "Priority help in hours, not days, when sales are on the line",
      "Email domain protection (SPF, DKIM, DMARC) kept firm",
      "Quarterly check-in against your business goals"]),
]


def monthly_report(client, plan_name, checks, risks):
    """checks: (label, done, note). Only done work is claimed as done."""
    lines = ["Monthly assurance report for %s" % client,
             "Plan: %s" % plan_name, ""]
    done = [c for c in checks if c[1]]
    pending = [c for c in checks if not c[1]]
    lines.append("What was protected this month:")
    if done:
        lines += ["- %s: %s" % (label, note) for label, _, note in done]
    else:
        lines.append("- Nothing recorded yet. This report claims only "
                     "work that was actually done.")
    if pending:
        lines += ["", "Still to do:"]
        lines += ["- %s: %s" % (label, note) for label, _, note in pending]
    lines += ["", "Open risks:"]
    lines += ["- %s" % r for r in risks] or \
             ["- None found in this month's checks."]
    lines += ["", "Next step: " + (
        "fix the first open risk above, then re-check it together."
        if risks else
        "keep the same checks running; nothing needs your decision.")]
    return "\n".join(lines)


def upsell_suggestion(risks):
    """An extra is offered only when a found risk justifies it."""
    joined = " ".join(risks).lower()
    if "dmarc" in joined or "spf" in joined or "dkim" in joined:
        return ("Email domain protection is worth adding: forged mail "
                "using your domain reaches your customers, and the fix "
                "is DNS records, not new software.")
    if "backup" in joined:
        return ("Tested off-site backups are worth adding: a backup "
                "that was never restored is a hope, not a backup.")
    if "password" in joined or "two-factor" in joined or "totp" in joined:
        return ("Two-factor sign-in for admin accounts is worth adding: "
                "a stolen password alone should not open the site.")
    return None
