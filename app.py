"""TrustLayer Care for Northstar Digital Studio (fictional demo business).

Security habits, on purpose:
- passwords stored only as slow salted hashes, optional TOTP second factor
- every SQL query parameterized, user text is data, never code
- everything a user typed is escaped before it reaches a page
- a CSRF token on every form that changes anything
- session cookie HttpOnly + SameSite=Lax, GET never changes state
- CSP and HSTS headers on every response
Run: python3 app.py  then open http://127.0.0.1:8000
Demo logins: owner / trustlayer   client / clientdemo
"""

import html
import re
import secrets
import subprocess
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server

import logic
import store

SESSIONS = {}  # token -> {"user": name, "role": role, "csrf": token}
PENDING_2FA = {}  # token -> username, password passed, code still owed

CSS = """
body{font-family:Georgia,serif;margin:0;color:#1f2a33;background:#f4f6f8}
header{background:#16324a;color:#eef4f8;padding:18px 5%}
header a{color:#9fd0e8;text-decoration:none;margin-right:18px}
main{max-width:980px;margin:0 auto;padding:24px 5%}
.card{background:#fff;border:1px solid #d7e0e7;border-radius:10px;
padding:16px 20px;margin:14px 0}
.plans{display:flex;gap:14px;flex-wrap:wrap}
.plan{flex:1 1 260px}
.price{font-size:30px;color:#16324a}
table{width:100%;border-collapse:collapse;font-size:15px}
td,th{padding:8px;border-bottom:1px solid #e3eaef;text-align:left}
button{background:#16324a;color:#fff;border:0;border-radius:6px;
padding:9px 16px;cursor:pointer;font-size:15px}
input,select,textarea{padding:8px;border:1px solid #b9c9d4;border-radius:6px;
width:100%;box-sizing:border-box;margin:4px 0 10px}
.bad{color:#9c2b2b}.warn{color:#9a6a12}.ok{color:#2e6b34}
.small{font-size:13px;color:#5a6b76}
pre{white-space:pre-wrap;background:#f4f6f8;padding:14px;border-radius:8px}
@media(max-width:640px){table{font-size:13px}td,th{padding:5px}}
"""


def esc(value):
    # User input is text to display, never HTML to run.
    return html.escape(str(value), quote=True)


def page(title, body, description=""):
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)} | Northstar Digital Studio</title>
<meta name="description" content="{esc(description)}">
<style>{CSS}</style></head><body>
<header><strong>Northstar Digital Studio</strong>
<nav><a href="/">Care plans</a><a href="/email-check">Email security check</a>
<a href="/login">Sign in</a><a href="/desk">Desk</a></nav></header>
<main>{body}</main>
<footer class="small" style="padding:0 5% 24px">TrustLayer Care demo.
Northstar Digital Studio is a fictional business; no real clients or
results are claimed.</footer></body></html>"""


def findings_html(title, findings):
    rows = "".join(
        f'<tr><td class="{esc(level)}">{esc(level)}</td>'
        f"<td>{esc(text)}</td></tr>" for level, text in findings)
    return f"<h3>{esc(title)}</h3><table>{rows}</table>"


def dns_txt(name):
    """Live TXT lookup through the system resolver. A domain typed by a
    visitor is validated first and passed as one argument, never a shell."""
    if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", name or ""):
        return ""
    try:
        out = subprocess.run(
            ["dig", "+short", "TXT", name], capture_output=True,
            text=True, timeout=6)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    records = []
    for line in out.stdout.splitlines():
        records.append("".join(re.findall(r'"([^"]*)"', line)))
    return records


def pick(records, prefix):
    for record in records or []:
        if record.lower().startswith(prefix):
            return record
    return ""


def run_email_check(domain, selector, pasted):
    """Pasted records win; otherwise live DNS. The report says which."""
    if pasted.get("spf") or pasted.get("dkim") or pasted.get("dmarc"):
        spf_r, dkim_r, dmarc_r = (pasted.get("spf", ""), pasted.get("dkim", ""),
                                  pasted.get("dmarc", ""))
        source = "records pasted into the form"
    else:
        spf_r = pick(dns_txt(domain), "v=spf1")
        dkim_records = dns_txt(f"{selector}._domainkey.{domain}")
        dkim_r = pick(dkim_records, "v=dkim1") or next(
            (r for r in dkim_records if "p=" in r.lower()), "")
        dmarc_r = pick(dns_txt(f"_dmarc.{domain}"), "v=dmarc1")
        source = f"live DNS TXT records for {domain}"
        if not (spf_r or dkim_r or dmarc_r):
            source += (" -- the lookup returned nothing at all, which "
                       "can also mean this network blocks DNS; paste "
                       "the records below to test them directly")
    spf = logic.analyze_spf(spf_r)
    dkim = logic.analyze_dkim(dkim_r, selector)
    dmarc = logic.analyze_dmarc(dmarc_r)
    verdict = logic.email_verdict(spf, dkim, dmarc)
    return source, verdict, spf, dkim, dmarc


def session_of(environ):
    cookie = environ.get("HTTP_COOKIE", "")
    match = re.search(r"session=([A-Za-z0-9_-]+)", cookie)
    return SESSIONS.get(match.group(1)) if match else None


def respond(start_response, body, status="200 OK", extra_headers=()):
    data = body.encode()
    headers = [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Content-Length", str(len(data))),
        ("Content-Security-Policy",
         "default-src 'none'; style-src 'unsafe-inline'; "
         "form-action 'self'; base-uri 'none'"),
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
    ] + list(extra_headers)
    start_response(status, headers)
    return [data]


def redirect(start_response, where, cookie=None):
    headers = [("Location", where)]
    if cookie:
        headers.append(("Set-Cookie", cookie))
    return respond(start_response, "Redirecting.", "303 See Other", headers)


def form_data(environ):
    length = int(environ.get("CONTENT_LENGTH") or 0)
    raw = environ["wsgi.input"].read(length).decode()
    return {k: v[0] for k, v in parse_qs(raw).items()}


def csrf_ok(session, form):
    return bool(session) and secrets.compare_digest(
        form.get("csrf", ""), session["csrf"])


def csrf_field(session):
    return f'<input type="hidden" name="csrf" value="{esc(session["csrf"])}">'


def home(conn):
    cards = ""
    for name, price, promise, features in store.plans(conn):
        items = "".join(f"<li>{esc(f)}</li>" for f in features)
        cards += f"""<div class="card plan"><h3>{esc(name)}</h3>
<p class="price">${price}<span class="small">/month</span></p>
<p><strong>{esc(promise)}</strong></p><ul>{items}</ul></div>"""
    body = f"""<h1>Your site stays open, trusted and earning</h1>
<p>Now that your site is live, let's make sure it stays fast, safe and
profitable month after month. You are not paying for updates and scans;
you are paying so the store never closes, customers never see a hacked
page, and nobody scrambles at 2 a.m. when something breaks.</p>
<div class="plans">{cards}</div>
<div class="card"><h2>Can strangers send email as your business?</h2>
<p>Forged mail using your domain lands in your customers' inboxes unless
SPF, DKIM and DMARC say otherwise. Check your domain in one minute.</p>
<p><a href="/email-check">Run the free email security check</a></p></div>"""
    return page("Website care plans", body,
                "Website care plans that keep small business sites online, "
                "secure and trusted, plus a free email domain check.")


def email_check_page(result=None):
    result_html = ""
    if result:
        source, verdict, spf, dkim, dmarc = result
        result_html = f"""<div class="card"><h2>{esc(verdict)}</h2>
<p class="small">Checked from {esc(source)}. A check that could not run
is reported as missing, never guessed.</p>
{findings_html("SPF, who may send", spf)}
{findings_html("DKIM, content signature", dkim)}
{findings_html("DMARC, what receivers do with failures", dmarc)}</div>"""
    body = f"""<h1>Email security check</h1>
<p>Enter a domain to read its live SPF, DKIM and DMARC records, or paste
records to test them before publishing. DKIM needs the selector your mail
provider gave you; 'default' and 'google' are common.</p>
<form method="post" action="/email-check">
<label>Domain<input name="domain" placeholder="example.com" required></label>
<label>DKIM selector<input name="selector" value="default"></label>
<details><summary class="small">Or paste records instead</summary>
<label>SPF record<input name="spf" placeholder="v=spf1 include:... -all"></label>
<label>DKIM record<input name="dkim" placeholder="v=DKIM1; k=rsa; p=..."></label>
<label>DMARC record<input name="dmarc" placeholder="v=DMARC1; p=reject; rua=mailto:..."></label>
</details>
<button>Check this domain</button></form>{result_html}"""
    return page("Email security check", body,
                "Check SPF, DKIM and DMARC records so forged email cannot "
                "pass as your business.")


def login_page(message=""):
    note = f'<p class="bad">{esc(message)}</p>' if message else ""
    body = f"""<h1>Sign in</h1>{note}
<form method="post" action="/login">
<label>Username<input name="username" autocomplete="username" required></label>
<label>Password<input type="password" name="password"
autocomplete="current-password" required></label>
<button>Sign in</button></form>
<p class="small">Demo accounts: owner / trustlayer, client / clientdemo.
Passwords are stored only as slow salted hashes. Accounts with two-factor
sign-in on are asked for a 30-second authenticator code next, and a
printed backup code works once if the phone is gone.</p>"""
    return page("Sign in", body)


def code_page(token, message=""):
    note = f'<p class="bad">{esc(message)}</p>' if message else ""
    body = f"""<h1>One more step</h1>{note}
<p>Enter the 6-digit code from your authenticator app. It changes every
30 seconds and works with no connection. No phone? A printed backup code
works once instead.</p>
<form method="post" action="/login/code">
<input type="hidden" name="token" value="{esc(token)}">
<label>Code<input name="code" autocomplete="one-time-code" required></label>
<button>Verify</button></form>"""
    return page("Two-factor sign-in", body)


def desk(conn, session, message=""):
    note = f'<p class="ok">{esc(message)}</p>' if message else ""
    user = store.get_user(conn, session["user"])
    scope_rows = "".join(
        f"<tr><td>{esc(title)}</td>"
        f"<td>{'included' if included else 'excluded'}</td></tr>"
        for title, included in store.scope_items(conn))
    request_rows = "".join(
        f"<tr><td>{esc(r['client'])}</td><td>{esc(r['text'])}</td>"
        f"<td>{esc(r['kind'])}</td><td>{esc(r['reply'])}</td></tr>"
        for r in store.change_requests(conn)) or \
        '<tr><td colspan="4">No change requests yet.</td></tr>'
    last = store.last_email_check(conn)
    risks = []
    if last and "Gaps" in last["verdict"]:
        risks.append("Email domain gaps on %s: %s"
                     % (last["domain"], last["verdict"]))
    if not user["totp_on"]:
        risks.append("Two-factor sign-in is off for the owner account.")
    report = logic.monthly_report(
        "Demo client", "Standard Progress", store.checks(conn), risks)
    upsell = logic.upsell_suggestion(risks)
    upsell_html = (f'<div class="card"><h2>Worth adding, and why</h2>'
                   f"<p>{esc(upsell)}</p></div>" if upsell else "")
    totp_state = "on" if user["totp_on"] else "off"
    owner_tools = ""
    if session["role"] == "owner":
        price_forms = "".join(
            f"""<form method="post" action="/desk/price">{csrf_field(session)}
<input type="hidden" name="plan" value="{esc(name)}">
<label>{esc(name)} price $<input name="price" type="number" min="1"
value="{price}"></label><button>Save price</button></form>"""
            for name, price, _, _ in store.plans(conn))
        owner_tools = f"""<div class="card"><h2>Your prices</h2>{price_forms}
<p class="small">You manage your own plan prices; no developer needed
for a price change.</p></div>"""
    body = f"""<h1>{esc(session['user'])} desk</h1>{note}
<div class="card"><h2>Account security</h2>
<p>Two-factor sign-in is <strong>{totp_state}</strong> for this account.</p>
<form method="post" action="/desk/totp">{csrf_field(session)}
<button>{'Turn off and regenerate' if user['totp_on'] else 'Turn on'} two-factor sign-in</button>
</form>
<p class="small">Turning it on shows a secret to add to an authenticator
app plus eight one-time backup codes. Print the backup codes and keep
them offline: losing the phone without them means losing the account.</p>
</div>
{owner_tools}
<div class="card"><h2>Statement of work</h2>
<p class="small">The shared standard. Inside it is a revision; outside
it is new work, priced before it is done or parked until after launch.</p>
<table>{scope_rows}</table></div>
<div class="card"><h2>Ask for a change</h2>
<form method="post" action="/desk/change">{csrf_field(session)}
<label>What would you like changed?
<textarea name="text" rows="3" required></textarea></label>
<button>Send request</button></form>
<table><tr><th>Who</th><th>Request</th><th>Kind</th><th>Reply</th></tr>
{request_rows}</table></div>
<div class="card"><h2>Monthly assurance report</h2><pre>{esc(report)}</pre>
<p class="small">Only work recorded as done is claimed as done.</p></div>
{upsell_html}
<form method="post" action="/logout">{csrf_field(session)}
<button>Sign out</button></form>"""
    return page("Desk", body)


def totp_setup_page(session, secret, codes):
    uri = logic.provisioning_uri(secret, session["user"])
    code_items = "".join(f"<li>{esc(c)}</li>" for c in codes)
    body = f"""<h1>Two-factor sign-in is on</h1>
<div class="card"><h2>Add this secret to your authenticator app</h2>
<p><code>{esc(secret)}</code></p>
<p class="small">Provisioning link for QR generators:<br>
<code>{esc(uri)}</code></p>
<p>Codes rotate every 30 seconds and work offline. A look-alike site
can still relay a code in real time, so check the address bar before
typing one.</p></div>
<div class="card"><h2>Print these backup codes now</h2>
<ul>{code_items}</ul>
<p>Each works once, then it is dead. Keep the printout somewhere safe
and offline. They are shown this one time; only hashes are stored.</p>
<p><a href="/desk">Back to the desk</a></p></div>"""
    return page("Two-factor setup", body)


def start_session(start_response, user):
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {"user": user["username"], "role": user["role"],
                       "csrf": secrets.token_urlsafe(24)}
    cookie = (f"session={token}; Path=/; HttpOnly; SameSite=Lax")
    return redirect(start_response, "/desk", cookie)


def app(environ, start_response):
    conn = store.init_db()
    method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
    session = session_of(environ)

    if path == "/" and method == "GET":
        return respond(start_response, home(conn))

    if path == "/email-check" and method == "GET":
        return respond(start_response, email_check_page())

    if path == "/email-check" and method == "POST":
        form = form_data(environ)
        domain = form.get("domain", "").strip().lower()
        selector = re.sub(r"[^a-zA-Z0-9_-]", "", form.get("selector", "default")) or "default"
        pasted = {k: form.get(k, "").strip() for k in ("spf", "dkim", "dmarc")}
        result = run_email_check(domain, selector, pasted)
        store.save_email_check(conn, domain or "(pasted records)",
                               result[1], result[0])
        return respond(start_response, email_check_page(result))

    if path == "/login" and method == "GET":
        return respond(start_response, login_page())

    if path == "/login" and method == "POST":
        form = form_data(environ)
        user = store.get_user(conn, form.get("username", "").strip())
        if not user or not logic.verify_password(
                form.get("password", ""), user["password_hash"]):
            return respond(start_response,
                           login_page("Username or password is wrong."),
                           "401 Unauthorized")
        if user["totp_on"]:
            token = secrets.token_urlsafe(24)
            PENDING_2FA[token] = user["username"]
            return respond(start_response, code_page(token))
        return start_session(start_response, user)

    if path == "/login/code" and method == "POST":
        form = form_data(environ)
        username = PENDING_2FA.get(form.get("token", ""))
        if not username:
            return respond(start_response, login_page("Start sign-in again."),
                           "401 Unauthorized")
        user = store.get_user(conn, username)
        code = form.get("code", "").strip()
        if logic.verify_totp(user["totp_secret"], code) or \
                store.use_backup_code(conn, user["id"], code):
            PENDING_2FA.pop(form["token"], None)
            return start_session(start_response, user)
        return respond(start_response,
                       code_page(form["token"], "That code did not match."),
                       "401 Unauthorized")

    if path == "/desk" and method == "GET":
        if not session:
            return redirect(start_response, "/login")
        return respond(start_response, desk(conn, session))

    if path.startswith("/desk/") or path == "/logout":
        if method != "POST" or not session:
            return respond(start_response, page("Not allowed", "<h1>Not allowed</h1>"),
                           "405 Method Not Allowed")
        form = form_data(environ)
        if not csrf_ok(session, form):
            return respond(start_response,
                           page("Blocked", "<h1>Request blocked</h1><p>The "
                                "form token did not match, so nothing was "
                                "changed.</p>"), "403 Forbidden")
        if path == "/logout":
            SESSIONS.pop(next((t for t, s in SESSIONS.items()
                               if s is session), ""), None)
            return redirect(start_response, "/",
                            "session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
        if path == "/desk/price" and session["role"] == "owner":
            try:
                price = max(1, int(form.get("price", "0")))
            except ValueError:
                price = None
            if price:
                store.set_plan_price(conn, form.get("plan", ""), price)
            return respond(start_response, desk(conn, session, "Price saved."))
        if path == "/desk/change":
            text = form.get("text", "").strip()
            if text:
                kind, reply = store.add_change_request(
                    conn, session["user"], text)
                return respond(start_response,
                               desk(conn, session, f"{kind}: {reply}"))
            return respond(start_response, desk(conn, session))
        if path == "/desk/totp":
            user = store.get_user(conn, session["user"])
            secret = logic.new_totp_secret()
            codes = logic.new_backup_codes()
            store.set_totp(conn, user["id"], secret, True)
            store.replace_backup_codes(conn, user["id"], codes)
            return respond(start_response,
                           totp_setup_page(session, secret, codes))

    return respond(start_response,
                   page("Not found", "<h1>Not found</h1>"), "404 Not Found")


if __name__ == "__main__":
    print("TrustLayer Care demo at http://127.0.0.1:8000")
    print("Demo logins: owner / trustlayer   client / clientdemo")
    make_server("127.0.0.1", 8000, app).serve_forever()
