import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import logic
import store


# Lesson 1: password storage
def test_password_roundtrip_and_wrong_password():
    stored = logic.hash_password("correct horse", rounds=1000)
    assert logic.verify_password("correct horse", stored)
    assert not logic.verify_password("wrong horse", stored)


def test_same_password_hashes_differently_per_user():
    a = logic.hash_password("qwerty", rounds=1000)
    b = logic.hash_password("qwerty", rounds=1000)
    assert a != b  # unique salt each time, rainbow tables get nothing


def test_stored_value_is_not_the_password_or_reversible():
    stored = logic.hash_password("hunter2", rounds=1000)
    assert "hunter2" not in stored
    assert stored.startswith("pbkdf2$")


# Lesson 2: TOTP and backup codes
def test_totp_matches_rfc6238_vector():
    # RFC 6238 test secret "12345678901234567890", time 59 -> 94287082,
    # so the 6-digit form is 287082.
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    assert logic.totp_code(secret, at_time=59) == "287082"


def test_totp_accepts_one_step_of_drift_only():
    secret = logic.new_totp_secret()
    now = 1_700_000_000
    assert logic.verify_totp(secret, logic.totp_code(secret, now), now)
    assert logic.verify_totp(
        secret, logic.totp_code(secret, now - 30), now)
    assert not logic.verify_totp(
        secret, logic.totp_code(secret, now - 300), now)


def test_backup_code_works_exactly_once():
    with tempfile.TemporaryDirectory() as tmp:
        conn = store.init_db(os.path.join(tmp, "t.db"))
        owner = store.get_user(conn, "owner")
        codes = logic.new_backup_codes()
        store.replace_backup_codes(conn, owner["id"], codes)
        assert store.use_backup_code(conn, owner["id"], codes[0])
        assert not store.use_backup_code(conn, owner["id"], codes[0])
        assert not store.use_backup_code(conn, owner["id"], "nope-nope")


# Lesson 3: SPF / DKIM / DMARC analysis
def test_spf_over_lookup_limit_fails_loudly():
    record = "v=spf1 " + " ".join(
        "include:_spf%d.example.com" % i for i in range(11)) + " -all"
    levels = [level for level, _ in logic.analyze_spf(record)]
    assert "bad" in levels


def test_spf_plus_all_and_huge_range_are_flagged():
    findings = logic.analyze_spf("v=spf1 ip4:203.0.113.0/8 +all")
    text = " ".join(t for _, t in findings)
    assert "every server" in text
    assert "large address range" in text


def test_spf_missing_and_softfail():
    assert logic.analyze_spf("")[0][0] == "bad"
    levels = [l for l, _ in logic.analyze_spf("v=spf1 mx ~all")]
    assert "warn" in levels


def test_dkim_missing_empty_and_good():
    assert logic.analyze_dkim("", "default")[0][0] == "bad"
    assert logic.analyze_dkim("v=DKIM1; k=rsa; p=", "default")[0][0] == "bad"
    assert logic.analyze_dkim(
        "v=DKIM1; k=rsa; p=MIGfMA0GCSq", "default")[0][0] == "ok"


def test_dmarc_stages_and_reporting():
    none = logic.analyze_dmarc("v=DMARC1; p=none")
    assert any("monitoring only" in t for _, t in none)
    assert any("no daily reports" in t.lower() for _, t in none)
    reject = logic.analyze_dmarc(
        "v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
    assert all(level == "ok" for level, _ in reject)
    assert logic.analyze_dmarc("")[0][0] == "bad"


def test_email_verdict_never_claims_clean_with_gaps():
    verdict = logic.email_verdict(
        logic.analyze_spf(""), logic.analyze_dkim("v=DKIM1; p=abc", "d"),
        logic.analyze_dmarc("v=DMARC1; p=reject; rua=mailto:a@b.c"))
    assert "Gaps" in verdict


# Lesson 4: scope control
SCOPE = [("Home and contact pages", 1), ("Copywriting of page text", 0)]


def test_included_request_is_a_revision():
    kind, _ = logic.classify_request(
        "Please fix the contact pages photo", SCOPE, goodwill_used=0)
    assert kind == "revision"


def test_excluded_request_is_a_priced_add_on():
    kind, reply = logic.classify_request(
        "Can you do the copywriting too?", SCOPE, goodwill_used=0)
    assert kind == "add-on"
    assert "excluded" in reply


def test_small_favour_is_goodwill_until_the_limit():
    kind, _ = logic.classify_request("Swap one photo please", SCOPE, 0)
    assert kind == "goodwill"
    kind, reply = logic.classify_request(
        "Swap one photo please", SCOPE, logic.GOODWILL_LIMIT)
    assert kind == "add-on"
    assert "after launch" in reply


# Lesson 5: care plans, report, upsell honesty
def test_plans_are_outcome_framed_three_tiers():
    names = [p[0] for p in logic.DEFAULT_PLANS]
    assert names == ["Basic Protection", "Standard Progress",
                     "Premium Partnership"]
    prices = [p[1] for p in logic.DEFAULT_PLANS]
    assert prices == sorted(prices)


def test_report_claims_only_done_work():
    report = logic.monthly_report(
        "Demo client", "Basic Protection",
        [("Backups", True, "restore tested"),
         ("Speed check", False, "next week")],
        ["DMARC policy still p=none"])
    assert "restore tested" in report
    assert "Still to do" in report
    assert "p=none" in report


def test_report_with_no_work_done_says_so():
    report = logic.monthly_report("Demo client", "Basic Protection", [], [])
    assert "claims only work that was actually done" in report


def test_upsell_only_when_a_risk_justifies_it():
    assert logic.upsell_suggestion([]) is None
    assert "Email domain" in logic.upsell_suggestion(["DMARC missing"])
    assert "Two-factor" in logic.upsell_suggestion(
        ["two-factor sign-in is off"])


def test_seeded_demo_users_verify_and_injection_finds_nobody():
    with tempfile.TemporaryDirectory() as tmp:
        conn = store.init_db(os.path.join(tmp, "t.db"))
        owner = store.get_user(conn, "owner")
        assert logic.verify_password("trustlayer", owner["password_hash"])
        assert store.get_user(conn, "' OR 1=1 --") is None
        assert len(store.plans(conn)) == 3
        assert store.scope_items(conn)
