"""SCAMSHIELD AI - single-file Flask app (backend + embedded frontend).
Run: pip install flask scikit-learn numpy requests gunicorn && python app.py
Env: SECRET_KEY, GSB_API_KEY (Google Safe Browsing, verified intel), ANTHROPIC_API_KEY (LLM chatbot)
"""
import os, re, json, sqlite3, secrets, math, time, html
from urllib.parse import urlparse
from datetime import datetime
from functools import wraps
import numpy as np, requests
from flask import Flask, request, session, jsonify, g, Response
from werkzeug.security import generate_password_hash, check_password_hash
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline, make_union
from sklearn.preprocessing import StandardScaler

ON_VERCEL = bool(os.environ.get("VERCEL"))
app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=(os.environ.get("PROD") == "1" or ON_VERCEL), MAX_CONTENT_LENGTH=64 * 1024)
# Vercel's deployment filesystem is read-only except /tmp
DB = os.environ.get("DB_PATH") or ("/tmp/scamshield.db" if ON_VERCEL else "scamshield.db")

# ---------------------------------------------------------------- database
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB); g.db.row_factory = sqlite3.Row
    return g.db
@app.teardown_appcontext
def close(_):
    d = g.pop("db", None)
    if d: d.close()
def init_db():
    c = sqlite3.connect(DB)
    c.executescript("""CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT, pw TEXT);
    CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, user_id INTEGER, kind TEXT, input TEXT, verdict TEXT,
    score INTEGER, reasons TEXT, actions TEXT, intel TEXT, created TEXT);""")
    c.commit(); c.close()

# ---------------------------------------------------------------- ML: URL model
SUS_TLD = {"zip","top","xyz","click","gq","tk","ml","cf","work","support","loan","rest","icu","cyou","monster","buzz"}
KW = ["login","verify","secure","update","account","bank","confirm","wallet","password","signin","billing","suspend","claim","otp","kyc","free","gift"]
BRANDS = ["paypal","google","apple","amazon","microsoft","netflix","sbi","hdfc","icici","paytm","facebook","instagram","dhl","fedex","irctc","whatsapp","binance"]
SHORT = {"bit.ly","tinyurl.com","t.co","goo.gl","is.gd","cutt.ly","rb.gy","shorturl.at"}
def norm(u):
    u = u.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", u, re.I): u = "http://" + u
    return u, urlparse(u)
def entropy(s):
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s)) if s else 0
def sld(h):
    p = h.split(".")
    return (p[-3] if len(p) > 2 and p[-2] in {"co","com","org","gov","ac","net"} else p[-2]) if len(p) > 1 else h
def url_feats(u):
    u, p = norm(u); h = (p.hostname or "").lower(); parts = h.split("."); low = u.lower()
    ip = bool(re.fullmatch(r"[\d.]+", h)) or ":" in h
    spoof = any(b in h and sld(h) != b for b in BRANDS)
    return [len(u), len(h), h.count("."), h.count("-"), sum(c.isdigit() for c in h) / max(len(h), 1), "@" in u, ip,
            p.scheme == "https", sum(k in low for k in KW), parts[-1] in SUS_TLD, entropy(h), "xn--" in h, spoof,
            max(len(parts) - 2, 0), low.count("//") > 1, len(p.query)]
LEGIT = ["https://www.google.com/search?q=weather","https://github.com/pallets/flask","https://www.amazon.in/dp/B08N5","https://www.wikipedia.org",
 "https://accounts.google.com/signin","https://www.sbi.co.in/web/personal-banking","https://paypal.com/myaccount","https://www.irctc.co.in",
 "https://stackoverflow.com/questions/1234","https://www.microsoft.com/en-in/windows","https://www.netflix.com/browse","https://news.ycombinator.com",
 "https://www.hdfcbank.com/personal","https://mail.google.com/mail/u/0","https://docs.python.org/3/library/re.html","https://www.apple.com/in/iphone"]
PHISH = ["http://paypal-secure-login.verify-account.xyz/signin","http://192.168.4.22/hdfc/login.php?verify=1","http://sbi-kyc-update.top/confirm-otp",
 "https://amazon.account-update.support/billing/verify","http://secure-paytm-wallet.click/claim-free-gift","http://login.microsoft.com.auth-check.tk/password",
 "http://xn--pypal-4ve.com/signin","http://bit.ly.free-gift-claim.icu/kyc","http://netflix-billing-suspend.work/update-account?id=88213",
 "http://icici-bank-verify-login.cyou/secure/account","https://apple.id-locked-confirm.monster/verify","http://user@paypal.com@evil-host.zip/login",
 "http://dhl-delivery-fee.top/pay?otp=1","http://facebook-security-alert.buzz/confirm-password","http://www.binance-wallet-verify.xyz/login"]
url_model = make_pipeline(StandardScaler(), LogisticRegression(C=0.5, max_iter=1000)).fit(
    np.array([url_feats(u) for u in LEGIT + PHISH], float), [0] * len(LEGIT) + [1] * len(PHISH))

def analyze_url(u):
    u0, p = norm(u); h = (p.hostname or "").lower(); f = url_feats(u0)
    if not h or "." not in h and ":" not in h: raise ValueError("Enter a valid URL or domain")
    ml = float(url_model.predict_proba(np.array([f], float))[0][1]) * 100
    pts, why = 0, []
    def add(c, w, msg):
        nonlocal pts
        if c: pts += w; why.append(msg)
    add(f[6], 35, "Host is a raw IP address instead of a domain name")
    add(f[5], 25, "URL contains '@', which can hide the real destination")
    add(f[12], 35, "Brand name used on a domain the brand does not own (possible impersonation)")
    add(f[9], 20, f"Uses a TLD often abused for scams (.{h.split('.')[-1]})")
    add(f[8] >= 2, 15, "Several credential/urgency keywords in URL (login, verify, kyc...)")
    add(f[3] >= 3, 10, "Many hyphens in the hostname")
    add(not f[7], 10, "Connection is not HTTPS")
    add(f[11], 25, "Punycode (xn--) domain, possible look-alike characters")
    add(f[13] >= 3, 15, "Excessive subdomain depth")
    add(f[0] > 75, 10, "Unusually long URL")
    add(h in SHORT, 15, "Link shortener hides the final destination")
    add(f[10] > 3.8, 8, "Hostname looks random (high entropy)")
    score = round(min(100, 0.5 * ml + 0.5 * min(pts, 100)))
    if not why: why.append("No common phishing indicators found in the URL structure")
    return score, why, {"ml": round(ml), "rules": min(pts, 100)}

# ---------------------------------------------------------------- ML: text model (email/SMS)
SCAM_T = ["Your SBI account is blocked. Update KYC immediately at http://sbi-kyc.top or it will be suspended",
 "URGENT: Share the OTP sent to your phone to verify your bank account","Congratulations! You won a lottery of $1,000,000. Claim your prize now by paying the processing fee",
 "Your parcel is held at customs. Pay Rs 49 delivery fee here to reschedule: http://dhl-pay.click","Dear customer, unusual sign-in detected. Verify your password within 24 hours or lose access",
 "Your PayPal account has been limited. Confirm your identity here immediately","You have been selected for a free gift card. Click the link and enter card details",
 "Your electricity will be disconnected tonight. Pay the pending bill now via this link","Send gift cards to the CEO urgently, I am in a meeting and cannot talk. Keep this confidential",
 "Dear beneficiary, I am a prince and need your help to transfer funds. You will receive 30% commission","Invoice attached. Open the attachment invoice.zip to review your overdue payment",
 "Your Netflix payment failed. Update billing information now to avoid cancellation","Earn Rs 5000 daily working from home. Pay registration fee and send your bank details",
 "Your Aadhaar and PAN are expiring, update now via link or your account will be frozen","Final notice: your tax refund is waiting. Submit your card number to receive it",
 "Your UPI request of Rs 9,999 is pending. Enter your PIN to receive money"]
HAM_T = ["Hey, are we still meeting for lunch tomorrow at 1pm?","Your OTP for login is 483920. Do not share it with anyone. - HDFC Bank (requested by you)",
 "Meeting notes from today are attached. Let me know if I missed anything","Your Amazon order #4021 has shipped and will arrive Thursday",
 "Thanks for your payment. Your receipt is available in your account dashboard","Reminder: your dentist appointment is on Friday at 10am",
 "Can you review my pull request when you get a chance?","Happy birthday! Hope you have a wonderful day with family","The quarterly report is ready. Sharing the draft for feedback",
 "Your cab is arriving in 3 minutes. Driver: Ravi, KA09 1234","Dinner at 8? I booked a table at the usual place","Your monthly statement is ready to view in the official mobile app",
 "Class is moved to room 204 tomorrow. Please bring your notes","Flight AI505 is on time. Boarding starts at 6:40pm at gate 12","Mom called, please ring her back when free","Team standup moved to 11:30 today"]
text_model = make_pipeline(make_union(TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True),
    TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)), LogisticRegression(C=5, max_iter=1000)
    ).fit(SCAM_T + HAM_T, [1] * len(SCAM_T) + [0] * len(HAM_T))
RULES = [
 (r"\b(otp|one[- ]time password|cvv|pin)\b.*\b(share|send|enter|tell|forward)\b|\b(share|send|enter|tell)\b.*\b(otp|cvv|pin)\b", 30, "Asks you to share an OTP/PIN/CVV, which real organisations never do", "otp"),
 (r"\b(urgent|immediately|within \d+ ?(hours|hrs|minutes)|act now|final notice|last warning|expires? (today|tonight))\b", 15, "Creates artificial urgency or threats", ""),
 (r"\b(won|winner|lottery|prize|jackpot|selected for|congratulations)\b", 20, "Lottery/prize language typical of advance-fee scams", ""),
 (r"\b(kyc|account (is )?(blocked|suspended|limited|frozen|locked)|verify your (account|identity|password))\b", 22, "Account-suspension / KYC pressure typical of banking phishing", ""),
 (r"\b(gift cards?|wire transfer|western union|bitcoin|crypto|processing fee|registration fee|delivery fee)\b", 20, "Requests unusual payment or fees", ""),
 (r"\b(parcel|package|courier|customs|delivery)\b.*(pay|fee|link|reschedule)", 18, "Fake delivery notice asking for payment or a link click", ""),
 (r"\b(password|card number|bank details|net ?banking|upi pin|aadhaar|pan)\b", 15, "Requests sensitive credentials or identity data", ""),
 (r"\b[\w.-]+\.(exe|scr|zip|rar|js|vbs|bat|iso|docm|xlsm|apk)\b", 25, "Mentions a risky attachment type (executable/archive/macro)", ""),
 (r"\b(dear (customer|beneficiary|user|sir/madam)|kindly)\b", 8, "Generic greeting instead of your name", ""),
 (r"\b(confidential|do not tell|keep (this )?secret)\b", 12, "Asks for secrecy, a classic social engineering tactic", ""),
]
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|xyz|top|click|tk|icu|in|co|support|work|zip|cyou|buzz|monster)\b(?:/[^\s]*)?", re.I)

def analyze_text(t, kind):
    ml = float(text_model.predict_proba([t])[0][1]) * 100
    pts, why, acts = 0, [], []
    for pat, w, msg, _ in RULES:
        if re.search(pat, t, re.I | re.S): pts += w; why.append(msg)
    urls = list(dict.fromkeys(URL_RE.findall(t)))[:5]
    for u in urls:
        s, w, _ = analyze_url(u)
        if s >= 35: pts += 25; why.append(f"Suspicious link detected: {u[:60]} (link risk {s}%)")
    if kind == "email":
        m = re.search(r"from:\s*(.*?)<([^>]+)>", t, re.I)
        if m:
            name, addr = m.group(1).lower(), m.group(2).lower().split("@")[-1]
            for b in BRANDS:
                if b in name and b not in addr: pts += 30; why.append(f"Sender name claims '{b}' but the address domain is {addr}")
        if re.search(r"reply-to:", t, re.I): pts += 5; why.append("Custom Reply-To header present; verify it matches the sender")
    score = round(min(100, 0.45 * ml + 0.55 * min(pts * 1.2, 100)))
    if score < 35 and not why: why.append("No scam patterns or suspicious links found")
    return score, why, urls, {"ml": round(ml), "rules": min(round(pts * 1.2), 100)}

def verdict(s): return "SAFE" if s < 35 else "SUSPICIOUS" if s < 65 else "PHISHING"
ACTIONS = {"SAFE": ["No strong threat signals, but stay cautious with unexpected requests.", "If unsure, contact the organisation using a number from its official website."],
 "SUSPICIOUS": ["Do not click links or open attachments until verified.", "Contact the sender through an official channel you find yourself.", "Never share OTP, PIN, passwords or card details."],
 "PHISHING": ["Do not click, reply, or open attachments. Delete or report the message.", "If you entered credentials, change that password now and enable 2FA.",
  "Contact your bank immediately if financial data was shared; report at cybercrime.gov.in (India) or your national CERT.", "Block the sender and warn others."]}

# ---------------------------------------------------------------- verified threat intel (separate from ML)
def intel(urls):
    key = os.environ.get("GSB_API_KEY")
    if not key: return {"source": "Google Safe Browsing", "status": "unchecked", "detail": "No GSB_API_KEY configured; no verified threat-intelligence lookup was performed."}
    try:
        r = requests.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", params={"key": key}, timeout=6, json={
            "client": {"clientId": "scamshield", "clientVersion": "1.0"}, "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"], "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"], "threatEntries": [{"url": norm(u)[0]} for u in urls]}})
        m = r.json().get("matches", [])
        return {"source": "Google Safe Browsing", "status": "listed" if m else "clean",
                "detail": ("Listed: " + ", ".join(sorted({x['threatType'] for x in m}))) if m else "Not on Google's lists. This does not prove a link is safe (new phishing sites are often unlisted)."}
    except Exception:
        return {"source": "Google Safe Browsing", "status": "unchecked", "detail": "Lookup failed or timed out."}

# ---------------------------------------------------------------- auth / security helpers
RL = {}
def limited(n=40, per=60):
    k = (request.remote_addr, request.endpoint); now = time.time()
    RL[k] = [t for t in RL.get(k, []) if now - t < per] + [now]
    return len(RL[k]) > n
def api(fn):
    @wraps(fn)
    def w(*a, **k):
        if limited(): return jsonify(error="Too many requests. Try again in a minute."), 429
        if request.method == "POST" and request.headers.get("X-CSRF") != session.get("csrf"): return jsonify(error="Invalid session token. Refresh the page."), 403
        return fn(*a, **k)
    return w
def auth(fn):
    @wraps(fn)
    def w(*a, **k):
        if "uid" not in session: return jsonify(error="Please sign in."), 401
        return fn(*a, **k)
    return w
@app.after_request
def hdr(r):
    r.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:"})
    # Never let the browser, bfcache or a CDN reuse a stale page/auth state (prevents a cached dashboard
    # being shown after logout or when the session has expired).
    if request.endpoint != "static": r.headers["Cache-Control"] = "no-store"
    return r
def body(): return request.get_json(silent=True) or {}

@app.get("/api/me")
@api
def me():
    session.setdefault("csrf", secrets.token_hex(16))
    u = db().execute("SELECT name,email FROM users WHERE id=?", (session.get("uid"),)).fetchone()
    return jsonify(csrf=session["csrf"], user=dict(u) if u else None, gsb=bool(os.environ.get("GSB_API_KEY")), llm=bool(os.environ.get("ANTHROPIC_API_KEY")))
@app.post("/api/register")
@api
def register():
    d = body(); e = str(d.get("email", "")).strip().lower(); n = str(d.get("name", "")).strip()[:60]; p = str(d.get("password", ""))
    if not re.fullmatch(r"[^@\s]{1,64}@[^@\s]+\.[a-z]{2,}", e) or not n: return jsonify(error="Enter a valid name and email."), 400
    if len(p) < 8 or not re.search(r"\d", p) or not re.search(r"[A-Za-z]", p): return jsonify(error="Password needs 8+ characters with letters and numbers."), 400
    try:
        c = db().execute("INSERT INTO users(email,name,pw) VALUES(?,?,?)", (e, n, generate_password_hash(p))); db().commit()
    except sqlite3.IntegrityError: return jsonify(error="That email is already registered."), 409
    session.clear(); session.update(uid=c.lastrowid, csrf=secrets.token_hex(16))
    return jsonify(ok=True, csrf=session["csrf"])
@app.post("/api/login")
@api
def login():
    d = body(); u = db().execute("SELECT * FROM users WHERE email=?", (str(d.get("email", "")).strip().lower(),)).fetchone()
    if limited(8, 300) or not u or not check_password_hash(u["pw"], str(d.get("password", ""))): return jsonify(error="Incorrect email or password."), 401
    session.clear(); session.update(uid=u["id"], csrf=secrets.token_hex(16))
    return jsonify(ok=True, csrf=session["csrf"])
@app.post("/api/logout")
@api
def logout(): session.clear(); return jsonify(ok=True)

@app.post("/api/scan")
@api
@auth
def scan():
    d = body(); kind = d.get("kind"); t = str(d.get("input", "")).strip()
    if kind not in ("url", "email", "sms") or not t or len(t) > (2048 if kind == "url" else 20000): return jsonify(error="Provide valid input (URL up to 2048 chars, text up to 20,000)."), 400
    try:
        if kind == "url":
            s, why, parts = analyze_url(t); urls = [norm(t)[0]]
        else:
            s, why, urls, parts = analyze_text(t, kind)
    except ValueError as e: return jsonify(error=str(e)), 400
    v = verdict(s); ti = intel(urls) if urls else {"source": "Google Safe Browsing", "status": "unchecked", "detail": "No links found in this content."}
    if ti["status"] == "listed": s, v = max(s, 90), "PHISHING"; why.insert(0, "Link is listed by Google Safe Browsing (verified intelligence)")
    acts = ACTIONS[v]; now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    c = db().execute("INSERT INTO scans(user_id,kind,input,verdict,score,reasons,actions,intel,created) VALUES(?,?,?,?,?,?,?,?,?)",
        (session["uid"], kind, t, v, s, json.dumps(why), json.dumps(acts), json.dumps({**ti, "model": parts, "urls": urls}), now)); db().commit()
    return jsonify(id=c.lastrowid, kind=kind, verdict=v, score=s, reasons=why, actions=acts, intel=ti, model=parts, urls=urls, created=now)
def row(r): return {**dict(r), "reasons": json.loads(r["reasons"]), "actions": json.loads(r["actions"]), "intel": json.loads(r["intel"])}
@app.get("/api/history")
@api
@auth
def history():
    rs = db().execute("SELECT id,kind,substr(input,1,90) input,verdict,score,created FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 200", (session["uid"],)).fetchall()
    return jsonify([dict(r) for r in rs])
@app.get("/api/stats")
@api
@auth
def stats():
    q = lambda s, *a: db().execute(s, (session["uid"], *a)).fetchall()
    by = {r[0]: r[1] for r in q("SELECT verdict,COUNT(*) FROM scans WHERE user_id=? GROUP BY verdict")}
    kinds = {r[0]: r[1] for r in q("SELECT kind,COUNT(*) FROM scans WHERE user_id=? GROUP BY kind")}
    days = [[r[0], r[1], r[2]] for r in q("SELECT substr(created,1,10),COUNT(*),SUM(verdict!='SAFE') FROM scans WHERE user_id=? GROUP BY 1 ORDER BY 1 DESC LIMIT 14")][::-1]
    return jsonify(total=sum(by.values()), safe=by.get("SAFE", 0), suspicious=by.get("SUSPICIOUS", 0), phishing=by.get("PHISHING", 0), kinds=kinds, days=days)
@app.get("/api/report/<int:i>")
@api
@auth
def report(i):
    r = db().execute("SELECT * FROM scans WHERE id=? AND user_id=?", (i, session["uid"])).fetchone()
    if not r: return jsonify(error="Not found"), 404
    r = row(r); e = html.escape; ti = r["intel"]
    col = {"SAFE": "#12a150", "SUSPICIOUS": "#d98a00", "PHISHING": "#d62839"}[r["verdict"]]
    doc = f"""<!doctype html><meta charset=utf-8><title>ScamShield Report #{r['id']}</title><style>body{{font:15px/1.6 system-ui;max-width:760px;margin:40px auto;padding:0 20px;color:#16202e}}
h1{{margin:0}}.v{{display:inline-block;padding:6px 16px;border-radius:6px;color:#fff;background:{col};font-weight:700}}pre{{background:#f3f5f8;padding:12px;white-space:pre-wrap;word-break:break-all;border-radius:6px}}
.b{{border-left:4px solid #888;padding:6px 14px;background:#f8f9fb}}</style><h1>SCAMSHIELD AI: Scan Report #{r['id']}</h1><p>{e(r['created'])} | Type: {e(r['kind'].upper())}</p>
<p><span class=v>{e(r['verdict'])}</span> &nbsp; Risk score: <b>{r['score']}%</b></p><h3>Scanned content (never opened or executed)</h3><pre>{e(r['input'])}</pre>
<h3>Detection explanation (model prediction)</h3><ul>{''.join(f'<li>{e(x)}</li>' for x in r['reasons'])}</ul>
<p>ML component: {r['intel'].get('model',{}).get('ml')}% | Rule component: {r['intel'].get('model',{}).get('rules')}%. These are statistical estimates, not confirmed facts.</p>
<h3>Verified threat intelligence</h3><div class=b><b>{e(ti['source'])}: {e(ti['status'].upper())}</b><br>{e(ti['detail'])}</div>
<h3>Recommended actions</h3><ul>{''.join(f'<li>{e(x)}</li>' for x in r['actions'])}</ul><hr><small>Automated analysis; verify with the organisation through official channels.</small>"""
    return Response(doc, mimetype="text/html", headers={"Content-Disposition": f"attachment; filename=scamshield-report-{i}.html"})

# ---------------------------------------------------------------- chatbot
KB = [(r"otp", "Never share an OTP, even with someone claiming to be your bank. Banks never ask for it by call, SMS or chat. If you shared one, call your bank right away and freeze the account."),
 (r"phish", "Phishing tricks you into entering credentials on a fake site. Check the domain carefully, don't click links in unexpected messages, and open the official site or app yourself."),
 (r"upi|payment|refund", "Entering a UPI PIN is only needed to SEND money, never to receive it. 'Collect requests' and refund links are common frauds."),
 (r"password|2fa|mfa", "Use a unique password per site with a password manager, and turn on authenticator-app 2FA for email and banking."),
 (r"clicked|entered|hacked|victim", "Act fast: change the affected passwords, enable 2FA, call your bank to block cards, run a malware scan, and report at cybercrime.gov.in (India) or your national CERT."),
 (r"sms|delivery|parcel|lottery", "Fake delivery and lottery SMS ask for small fees or card details. Real couriers don't ask for payment via random links; track using the official app."),
 (r"attachment|email", "Be wary of .zip, .exe, .docm, .iso attachments and mismatched sender domains. Hover over links before clicking, and verify unexpected requests by phone.")]
@app.post("/api/chat")
@api
@auth
def chat():
    msgs = [m for m in (body().get("messages") or [])[-10:] if m.get("role") in ("user", "assistant") and isinstance(m.get("content"), str)]
    if not msgs or msgs[-1]["role"] != "user" or len(msgs[-1]["content"]) > 3000: return jsonify(error="Send a message up to 3000 characters."), 400
    key = os.environ.get("ANTHROPIC_API_KEY")
    if key:
        try:
            r = requests.post("https://api.anthropic.com/v1/messages", timeout=40, headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                json={"model": os.environ.get("CLAUDE_MODEL", "claude-sonnet-4-6"), "max_tokens": 600, "messages": [{"role": m["role"], "content": m["content"][:3000]} for m in msgs],
                "system": "You are ScamShield AI's cybersecurity assistant. Explain scams, analyse described threats, and give concise practical safety steps. Never ask for passwords or OTPs. Be clear when you are uncertain."})
            return jsonify(reply=r.json()["content"][0]["text"], mode="llm")
        except Exception: pass
    q = msgs[-1]["content"].lower()
    for p, a in KB:
        if re.search(p, q): return jsonify(reply=a, mode="kb")
    return jsonify(reply="I can help with phishing, OTP fraud, fake delivery or bank messages, passwords and what to do after a scam. Describe what happened or paste a suspicious message into the scanner for a full analysis.", mode="kb")

@app.get("/")
def index(): return Response(PAGE, mimetype="text/html")

# Direct URL access / refresh on any non-API path serves the same app shell (the auth gate in the
# page decides login vs dashboard). Unknown /api/* paths still return a JSON 404.
@app.get("/<path:p>")
def spa(p):
    if p == "api" or p.startswith("api/"): return jsonify(error="Not found"), 404
    return Response(PAGE, mimetype="text/html")

PAGE = r"""<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover"><title>SCAMSHIELD AI</title>
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;700&family=Inter:wght@400;500&family=JetBrains+Mono:wght@400;500&family=Orbitron:wght@500;700&family=Share+Tech+Mono&display=swap" rel=stylesheet>
<script defer src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
<script defer src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
:root{--bg:#070707;--p:#0e0e0e;--p2:#161616;--ln:#262626;--tx:#f4f4f4;--mu:#8c8c8c;--ac:#ff3d1f;--ok:#3ddc84;--wa:#ffb020;--ease:cubic-bezier(.2,.7,.1,1)}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%;background:var(--bg)}
body{margin:0;min-height:100vh;min-height:100dvh;background:var(--bg);color:var(--tx);font:15px/1.55 'Inter',system-ui,sans-serif;overflow-x:hidden;-webkit-tap-highlight-color:transparent}
h1,h2,h3,.lg{font-family:'Space Grotesk',system-ui,sans-serif;margin:0;letter-spacing:-.01em}
button,input,textarea{font:inherit;color:inherit}
canvas{max-width:100%}
#glow{position:fixed;left:0;top:0;width:520px;height:520px;border-radius:50%;pointer-events:none;transform:translate(-50%,-50%);background:radial-gradient(closest-side,#ff3d1f1f,transparent);z-index:0;opacity:0;transition:opacity .4s}
.app{display:grid;grid-template-columns:230px minmax(0,1fr);min-height:100vh;min-height:100dvh;position:relative;z-index:1}
aside{background:var(--p);border-right:1px solid var(--ln);padding:22px 14px;position:sticky;top:0;height:100vh;height:100dvh;display:flex;flex-direction:column;gap:4px;min-width:0}
.lg{font-size:18px;font-weight:700;padding:0 10px 20px;display:flex;gap:10px;align-items:center;text-transform:uppercase;letter-spacing:.04em}
.lg i{width:24px;height:24px;flex:none;background:var(--ac);clip-path:polygon(50% 0,100% 25%,100% 75%,50% 100%,0 75%,0 25%);animation:spin 8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
nav button{display:block;width:100%;text-align:left;background:none;border:0;padding:10px 12px;border-radius:4px;color:var(--mu);cursor:pointer;font-family:'Space Grotesk',sans-serif;transition:background .25s,color .25s,padding .25s var(--ease)}
nav button:hover{background:var(--p2);color:var(--tx);padding-left:18px}
nav button.on{background:var(--ac);color:#000;font-weight:700}
main{padding:28px 34px;max-width:1200px;width:100%;min-width:0}
.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:22px;gap:10px;flex-wrap:wrap}
.top>div{min-width:0}
.card{background:var(--p);border:1px solid var(--ln);border-radius:4px;padding:20px;min-width:0;overflow-wrap:anywhere;transition:border-color .3s}
.card:hover{border-color:#3a3a3a}
.grid{display:grid;gap:16px}
.grid>*{min-width:0}
textarea,input{width:100%;background:#0a0a0a;border:1px solid var(--ln);border-radius:4px;padding:12px 14px;outline:none;transition:border-color .2s,box-shadow .2s}
textarea{min-height:170px;resize:vertical}
textarea:focus,input:focus,button:focus-visible{border-color:var(--ac);box-shadow:0 0 0 2px #ff3d1f44}
.act{display:flex;gap:10px;margin-top:12px;align-items:center;flex-wrap:wrap}
.act>input{flex:1 1 220px}
.btn{background:var(--ac);border:0;padding:12px 24px;border-radius:4px;font-weight:700;cursor:pointer;color:#000;font-family:'Space Grotesk',sans-serif;text-transform:uppercase;letter-spacing:.05em;transition:transform .25s var(--ease),box-shadow .25s}
.btn:hover{transform:translateY(-2px);box-shadow:0 10px 26px -10px #ff3d1fcc}
.btn:active{transform:translateY(0)}
.btn:disabled{opacity:.5;transform:none;box-shadow:none}
.ghost{background:none;border:1px solid var(--ln);padding:9px 16px;border-radius:4px;cursor:pointer;color:var(--tx);transition:border-color .25s,color .25s}
.ghost:hover{border-color:var(--ac);color:var(--ac)}
.pill{padding:3px 12px;border-radius:2px;font-weight:700;font-size:12px;letter-spacing:.05em;font-family:'JetBrains Mono',monospace;white-space:nowrap}
.SAFE{background:#3ddc8422;color:var(--ok)}.SUSPICIOUS{background:#ffb02022;color:var(--wa)}.PHISHING{background:#ff3d1f22;color:var(--ac)}
.res{display:grid;grid-template-columns:150px minmax(0,1fr);gap:22px;margin-top:18px}
.res>*{min-width:0}
.ring{width:140px;height:140px;border-radius:50%;display:grid;place-items:center;position:relative;margin:0 auto}
.ring::before{content:"";position:absolute;inset:11px;background:var(--p);border-radius:50%}
.ring b{position:relative;font:700 28px 'Space Grotesk'}
ul.l{padding-left:18px;margin:6px 0}ul.l li{margin:4px 0;overflow-wrap:anywhere}
.intel{border:1px dashed var(--ln);border-radius:4px;padding:12px;margin-top:12px;background:#0a0a0a;overflow-wrap:anywhere}
.mu{color:var(--mu)}.sm{font-size:13px}
.tbl-wrap{width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch;overscroll-behavior-x:contain}
table{width:100%;border-collapse:collapse}
.tbl-wrap table{min-width:560px}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--ln)}
th{color:var(--mu);font-weight:500;font-size:12px;text-transform:uppercase;letter-spacing:.08em;white-space:nowrap}
td.tr{max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chat{height:min(380px,52vh);overflow:auto;display:flex;flex-direction:column;gap:10px;padding:4px;-webkit-overflow-scrolling:touch}
.m{max-width:80%;padding:10px 14px;border-radius:4px;white-space:pre-wrap;overflow-wrap:anywhere}
.m.u{align-self:flex-end;background:var(--ac);color:#000}
.m.a{background:var(--p2)}
.view{display:none}.view.on{display:block}
.err{color:var(--ac);min-height:20px}

/* ---- auth gate: exactly one of loading / guest / authed is ever visible ----
   body[data-s] starts as "loading" in the HTML itself, so the very first paint is the loading
   screen. The dashboard (.app) is not displayed at all until the session is verified. */
body[data-s=loading] .app,body[data-s=guest] .app{display:none}
body[data-s=loading] #auth,body[data-s=authed] #auth{display:none}
body:not([data-s=loading]) #boot{display:none}
#boot{position:fixed;inset:0;z-index:10;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;
background:radial-gradient(700px 420px at 50% 0,#ff3d1f26,transparent 70%),#050505}
#boot .lg{font-size:22px;padding:0;letter-spacing:.06em}
#boot .ld{width:170px;height:2px;background:var(--ln);overflow:hidden;position:relative}
#boot .ld::after{content:"";position:absolute;left:0;top:0;bottom:0;width:40%;background:var(--ac);animation:ld 1.1s var(--ease) infinite}
@keyframes ld{from{transform:translateX(-100%)}to{transform:translateX(260%)}}
#boot small{font:11px 'JetBrains Mono',monospace;color:var(--mu);letter-spacing:.14em;text-transform:uppercase}

/* login overlay */
#auth{--pk:#ff3d1f;--cy:#e8e8e8;--yl:#ffb020;position:fixed;inset:0;z-index:9;display:flex;align-items:center;justify-content:center;padding:16px;overflow:auto;font-family:'Share Tech Mono',monospace;
background:radial-gradient(700px 420px at 50% 0,#ff3d1f26,transparent 70%),#050505}
#auth .card{width:min(440px,100%);display:grid;gap:14px;padding:34px 30px;border:1px solid var(--pk);border-radius:0;background:#0a0a0a;margin:auto}
#auth .lg{font-family:Orbitron,system-ui,sans-serif;font-size:24px;letter-spacing:3px;color:var(--cy);padding:0}
#auth .lg i{background:var(--pk)}
#auth h3{font-family:Orbitron,system-ui,sans-serif;font-size:13px;font-weight:500;color:var(--pk);letter-spacing:2px}
#auth input{background:#050505;border:1px solid #444;border-radius:0;color:var(--cy);padding:13px 14px;letter-spacing:.5px;font-family:inherit}
#auth input::placeholder{color:#777}
#auth input:focus{border-color:var(--pk);box-shadow:0 0 0 1px var(--pk)}
#auth .btn{border-radius:0;background:var(--pk);color:#000;font-family:Orbitron,system-ui,sans-serif;letter-spacing:2px}
#auth .btn:hover{background:var(--yl)}
#auth .ghost{border-radius:0;border:1px dashed #666;color:var(--cy);font-family:inherit}
#auth .ghost:hover{border-color:var(--pk);color:var(--pk)}
#auth .err{color:var(--yl)}
#auth .tag{color:var(--mu);font-size:12px;display:flex;justify-content:space-between;gap:8px}
#auth .tag b{color:var(--ok);font-weight:400}
.mod{position:fixed;inset:0;background:#000a;display:none;place-items:center;z-index:8;padding:16px}
.mod.on{display:grid}
.mod .card{width:min(680px,100%);max-height:90vh;overflow:auto}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}

/* dashboard */
.ticker{overflow:hidden;border-top:1px solid var(--ln);border-bottom:1px solid var(--ln);padding:11px 0;margin-bottom:26px;white-space:nowrap;background:#0b0b0b}
.track{display:inline-flex;gap:48px;animation:tick 30s linear infinite;font:500 12px 'JetBrains Mono',monospace;letter-spacing:.14em;color:var(--mu)}
.track span{display:inline-flex;align-items:center;gap:48px}
.track span::after{content:"✳";color:var(--ac)}
@keyframes tick{to{transform:translateX(-50%)}}
.hero{position:relative;padding:8px 0 30px}
.hero-tag{font:12px 'JetBrains Mono',monospace;color:var(--mu);letter-spacing:.14em;display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px}
.hero-tag .dot{width:8px;height:8px;border-radius:50%;background:var(--ac);animation:pulse 1.6s infinite;flex:none}
@keyframes pulse{0%{box-shadow:0 0 0 0 #ff3d1faa}70%{box-shadow:0 0 0 10px #ff3d1f00}100%{box-shadow:0 0 0 0 #ff3d1f00}}
.hero-h{font:700 clamp(38px,6vw,74px)/0.98 'Space Grotesk',system-ui,sans-serif;text-transform:uppercase;letter-spacing:-.03em;margin-bottom:18px;overflow-wrap:anywhere}
.hero-h .ln{display:block;overflow:hidden;padding-bottom:4px}
.hero-h .ln>span{display:inline-block}
.hero-h .hl{color:var(--ac)}
.hero p{max-width:520px;color:var(--mu);margin:0 0 22px}
.hero-cta{display:flex;gap:12px;flex-wrap:wrap}
.mon-status{display:flex;align-items:center;gap:12px;font:12px 'JetBrains Mono',monospace;color:var(--mu);flex-wrap:wrap;margin-top:18px}
.lvl{padding:5px 10px;background:var(--ac);color:#000;font-weight:700;letter-spacing:.06em}
.scene{position:relative;height:320px;border:1px solid var(--ln);background:radial-gradient(circle at 60% 30%,#ff3d1f1a,transparent 60%),#050505;overflow:hidden;margin-bottom:16px}
.scene canvas{display:block;width:100%!important;height:100%!important}
.scene::after{content:"";position:absolute;left:0;right:0;height:60px;top:-60px;background:linear-gradient(transparent,#ff3d1f1c,transparent);pointer-events:none;animation:sweep 5s linear infinite;z-index:1}
@keyframes sweep{to{top:100%}}
.scene .tag{position:absolute;left:14px;top:12px;font:11px 'JetBrains Mono',monospace;color:var(--mu);pointer-events:none;letter-spacing:.1em;z-index:2}
.scene .tape{position:absolute;left:-8%;right:-8%;height:26px;background:var(--ac);color:#000;font:700 11px 'JetBrains Mono',monospace;letter-spacing:.2em;display:flex;align-items:center;justify-content:space-around;white-space:nowrap;pointer-events:none;z-index:2;opacity:.94}
.scene .tape.t1{top:38%;transform:rotate(-7deg)}
.scene .tape.t2{top:72%;transform:rotate(5deg);background:#f4f4f4}
.kcards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin-bottom:16px}
.kcard{min-width:0}
.kcard .face{background:var(--p);border:1px solid var(--ln);padding:18px;position:relative;height:100%}
.kcard .face::before{content:"";position:absolute;left:0;top:0;width:100%;height:3px;background:var(--c)}
.kcard .idx{font:11px 'JetBrains Mono',monospace;color:var(--mu);letter-spacing:.1em;display:block;margin-bottom:8px}
.kcard b{font:700 40px 'Space Grotesk',sans-serif;display:block;letter-spacing:-.03em;line-height:1;font-variant-numeric:tabular-nums}
.kcard span.lbl{color:var(--mu);font-size:13px;text-transform:uppercase;letter-spacing:.06em}
.kcard .bar{height:3px;background:var(--ln);margin-top:14px;overflow:hidden}
.kcard .bar i{display:block;height:100%;width:0;background:var(--c);transition:width 1s var(--ease)}
.kcard.t{--c:#f4f4f4}.kcard.b{--c:var(--ac)}.kcard.s{--c:var(--ok)}.kcard.w{--c:var(--wa)}
.kcard.b b{color:var(--ac)}.kcard.s b{color:var(--ok)}.kcard.w b{color:var(--wa)}
.mon-main{grid-template-columns:1fr 1fr;margin-bottom:16px}
.gauge-wrap{display:flex;align-items:center;gap:22px;flex-wrap:wrap}
.gauge-box{width:170px;height:170px;flex:none}
.gauge-box canvas{width:100%!important;height:100%!important}
.chart-box{position:relative;width:100%}

/* ======================= RESPONSIVE ======================= */
@media(min-width:1600px){.app{max-width:1600px;margin:0 auto}}
@media(max-width:1200px){main{padding:24px 26px}}
@media(max-width:1024px){.kcards{grid-template-columns:repeat(2,minmax(0,1fr))}}

/* tablets and phones: header bar with scrolling tabs instead of sidebar */
@media(max-width:900px){
  .app{grid-template-columns:minmax(0,1fr)}
  aside{position:relative;top:auto;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;gap:10px 14px;padding:12px 16px 0;border-right:0;border-bottom:1px solid var(--ln)}
  .lg{padding:0;font-size:16px;flex:none}
  nav{order:3;flex:1 1 100%;display:flex;gap:6px;overflow-x:auto;scrollbar-width:none;-webkit-overflow-scrolling:touch;margin:0 -16px;padding:2px 16px 10px;scroll-snap-type:x proximity}
  nav::-webkit-scrollbar{display:none}
  nav button{flex:none;width:auto;white-space:nowrap;padding:9px 14px;scroll-snap-align:start}
  nav button:hover{padding-left:14px}
  aside>div:last-child{margin:0 0 0 auto!important;display:flex;align-items:center;gap:10px;order:2;flex-wrap:wrap}
  aside>div:last-child #who{max-width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  aside>div:last-child #out{margin:0!important}
  main{padding:20px 16px 48px}
  .top{margin-bottom:16px}
  .res{grid-template-columns:1fr}
  .ring{margin:0 auto}
  .mon-main{grid-template-columns:1fr}
  .kcards{grid-template-columns:repeat(2,minmax(0,1fr))}
  .scene{height:260px}
}

/* phones */
@media(max-width:600px){
  body{font-size:14px}
  .lg{font-size:15px}
  aside{padding:10px 12px 0}
  nav{margin:0 -12px;padding:2px 12px 10px}
  aside>div:last-child #who{display:none}
  main{padding:16px 12px 56px}
  .top h2,h2{font-size:21px}
  .top .mu{font-size:13px}
  .card{padding:16px}
  .hero{padding:4px 0 20px}
  .hero-tag{font-size:10px;letter-spacing:.1em}
  .hero-h{font-size:clamp(34px,11vw,48px)}
  .hero p{font-size:14px;margin-bottom:18px}
  .hero-cta{flex-direction:column;gap:10px;width:100%}
  .hero-cta .btn,.hero-cta .ghost{width:100%;text-align:center}
  .mon-status{font-size:11px;gap:8px;margin-top:14px}
  .ticker{margin-bottom:18px;padding:9px 0}
  .track{font-size:10px}
  .scene{height:200px;margin-bottom:12px}
  .scene .tag{font-size:9px;top:10px;left:10px}
  .scene .tape{font-size:9px;height:22px}
  .kcards{gap:10px;margin-bottom:12px}
  .kcard .face{padding:14px}
  .kcard .idx{font-size:10px}
  .kcard b{font-size:28px}
  .kcard span.lbl{font-size:11px}
  .gauge-wrap{justify-content:center;text-align:center;flex-direction:column}
  .gauge-box{width:150px;height:150px}
  .chart-box{height:190px!important}
  .act{flex-direction:column;align-items:stretch}
  .act>input,.act>.btn,.act>.ghost{width:100%;flex:none}
  .act .err{min-height:0}
  .chat{height:min(320px,50vh)}
  .m{max-width:90%}
  .btn{padding:12px 18px}
  .ring{width:120px;height:120px}
  .ring b{font-size:22px}
  .mod{padding:8px}
  .mod .card{padding:16px}
  #auth{padding:12px}
  #auth .card{padding:26px 20px}
  input,textarea{font-size:16px}
  button,.ghost,.btn,nav button{min-height:44px}
  nav button{min-height:40px}
  td.tr{max-width:150px}
  th,td{padding:9px 7px}
  .tbl-wrap table{min-width:520px}
}
@media(max-width:360px){
  .kcard b{font-size:24px}
  .hero-h{font-size:32px}
  .ring{width:104px;height:104px}
}
@media(hover:none){
  .card:hover{border-color:var(--ln)}
  .btn:hover{transform:none;box-shadow:none}
  .ghost:hover{border-color:var(--ln);color:var(--tx)}
  nav button:hover{padding-left:12px;background:none;color:var(--mu)}
  nav button.on:hover{background:var(--ac);color:#000}
}
</style></head><body data-s=loading>
<div id=glow></div>
<div id=boot role=status aria-live=polite><div class=lg><i></i><span>SCAMSHIELD AI</span></div><div class=ld></div><small>Verifying session...</small></div>
<div id=auth><div class=card><div class=lg><i></i><span>SCAMSHIELD AI</span></div><div class=tag><span>// threat defense grid</span><b>● ONLINE</b></div><h3 id=at>&gt; AUTHENTICATE TO ENTER</h3><input id=an placeholder="Full name" hidden autocomplete=name>
<input id=ae type=email placeholder=Email autocomplete=email><input id=ap type=password placeholder="Password (8+ chars, letters and numbers)" autocomplete=current-password>
<div class=err id=aerr></div><button class=btn id=ago>JACK IN</button><button class=ghost id=asw>Create an account</button></div></div>
<div class=app><aside><div class=lg><i></i>SCAMSHIELD</div><nav id=nav>
<button data-v=dash class=on>Dashboard</button><button data-v=url>URL scanner</button><button data-v=email>Email scanner</button><button data-v=sms>SMS scanner</button><button data-v=bot>Security assistant</button><button data-v=hist>Scan history</button></nav>
<div style="margin-top:auto" class="sm mu"><div id=who></div><button class=ghost id=out style="margin-top:8px">Sign out</button></div></aside>
<main>
<section class="view on" id=v-dash>
  <div class=ticker><div class=track id=tk></div></div>
  <div class=hero>
    <div class=hero-tag><span class=dot></span>LIVE PROTECTION · <span id=feeds>connecting...</span></div>
    <h1 class=hero-h><span class=ln><span>Stop scams</span></span><span class=ln><span>before they</span></span><span class=ln><span class=hl>reach you.</span></span></h1>
    <p>Scan links, emails and texts in seconds. Every verdict explains itself, and every number is tied to a real scan.</p>
    <div class=hero-cta><button class=btn data-go=url>Scan a link →</button><button class=ghost data-go=email>Check an email</button></div>
    <div class=mon-status><span id=clock>--:--:--</span><span class=lvl id=lvl>LEVEL: --</span></div>
  </div>
  <div class=scene id=scene3d><div class=tag>// 3D THREAT SCENE</div><div class="tape t1">PHISHING · SMISHING · VISHING · MALWARE · PHISHING · SMISHING · VISHING</div><div class="tape t2">THREATS REQUIRE ADVANCED SOLUTIONS · THREATS REQUIRE ADVANCED SOLUTIONS</div></div>
  <div class=kcards>
    <div class="kcard t"><div class=face><span class=idx>01 / TOTAL</span><b id=k1>0</b><span class=lbl>Total scans</span><div class=bar><i id=b1></i></div></div></div>
    <div class="kcard b"><div class=face><span class=idx>02 / PHISH</span><b id=k2>0</b><span class=lbl>Threats detected</span><div class=bar><i id=b2></i></div></div></div>
    <div class="kcard s"><div class=face><span class=idx>03 / SAFE</span><b id=k3>0</b><span class=lbl>Safe scans</span><div class=bar><i id=b3></i></div></div></div>
    <div class="kcard w"><div class=face><span class=idx>04 / REVIEW</span><b id=k4>0</b><span class=lbl>Suspicious scans</span><div class=bar><i id=b4></i></div></div></div>
  </div>
  <div class="grid mon-main">
    <div class=card>
      <div class=gauge-wrap>
        <div class=gauge-box id=gaugebox></div>
        <div style="min-width:0;flex:1 1 180px"><h3 style="text-transform:uppercase">Average risk</h3><p class="mu sm">Built from the risk scores of your 20 most recent scans. Higher values mean more of your recent content looked malicious.</p><b id=gv style="font:700 32px 'Space Grotesk';color:var(--ac)">0%</b></div>
      </div>
    </div>
    <div class=card><h3 style="margin-bottom:10px;text-transform:uppercase">Verdict mix</h3><div class=chart-box style="height:220px"><canvas id=c2></canvas></div></div>
  </div>
  <div class=card style="margin-bottom:16px"><h3 style="margin-bottom:10px;text-transform:uppercase">Scan activity · 14 days</h3><div class=chart-box style="height:200px"><canvas id=c1></canvas></div></div>
  <div class=card><h3 style="margin-bottom:6px;text-transform:uppercase">Live threat feed</h3><div id=recent></div></div>
</section>
<section class=view id=v-url></section><section class=view id=v-email></section><section class=view id=v-sms></section>
<section class=view id=v-bot><div class=top><div><h2>Security assistant</h2><span class=mu id=botmode></span></div></div><div class=card><div class=chat id=chat><div class="m a">Ask me about phishing, OTP fraud, fake delivery messages, or what to do after a scam.</div></div>
<div class=act><input id=ci placeholder="Ask a security question"><button class=btn id=cs>Send</button></div></div></section>
<section class=view id=v-hist><div class=top><h2>Scan history</h2></div><div class=card id=histbox></div></section>
</main></div>
<div class=mod id=mod><div class=card id=modc></div></div>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let csrf='',charts={},msgs=[],reg=false;const COL={SAFE:'#3ddc84',SUSPICIOUS:'#ffb020',PHISHING:'#ff3d1f'};
const REDUCE=matchMedia('(prefers-reduced-motion: reduce)').matches;

/* Auth gate: the single source of truth for which screen is visible.
   'loading' (initial, set in the HTML) -> 'guest' (login) or 'authed' (dashboard). */
function setState(s){document.body.dataset.s=s}
function showAuth(){setState('guest')}

async function api(p,m='GET',b){const r=await fetch('/api/'+p,{method:m,cache:'no-store',headers:{'Content-Type':'application/json','X-CSRF':csrf},body:b?JSON.stringify(b):undefined});
 const d=await r.json().catch(()=>({error:'Server error'}));if(r.status===401&&p!=='login')showAuth();
 if(!r.ok){const e=new Error(d.error||'Request failed');e.status=r.status;throw e}return d}

/* ticker, glow, count-up */
const TICK=['PHISHING','SMISHING','VISHING','QUISHING','BEC FRAUD','CREDENTIAL HARVESTING','ADVANCE-FEE SCAMS','OTP THEFT','FAKE DELIVERY','MALWARE LINKS'];
$('#tk').innerHTML=[...TICK,...TICK].map(t=>`<span>${t}</span>`).join('');
if(matchMedia('(hover:hover)').matches)addEventListener('pointermove',e=>{const g=$('#glow');g.style.left=e.clientX+'px';g.style.top=e.clientY+'px';g.style.opacity=1});
function countTo(id,target){const el=$('#'+id),from=+el.dataset.v||0;el.dataset.v=target;if(REDUCE){el.textContent=target;return}
 const t0=performance.now();(function f(now){const p=Math.min(1,(now-t0)/900),e=1-Math.pow(1-p,3);el.textContent=Math.round(from+(target-from)*e);if(p<1)requestAnimationFrame(f)})(t0)}

/* scanners */
const META={url:['URL scanner','Check a link for phishing signals. The link is analysed as text and is never opened.','https://example-bank-login.xyz/verify','input'],
 email:['Email scanner','Paste the full email, including the From line, to check links, sender and requests.','From: PayPal Support <help@paypa1-secure.top>\nSubject: Account limited\n\nDear customer, verify your password within 24 hours: http://paypal-verify.top/login','area'],
 sms:['SMS scanner','Paste a text message to check for OTP fraud, fake delivery, lottery and payment scams.','Your parcel is held. Pay Rs 49 fee at http://dhl-pay.click to reschedule.','area']};
for(const k in META){const[t,d,ph,ty]=META[k];$('#v-'+k).innerHTML=`<div class=top><div><h2>${t}</h2><span class=mu>${d}</span></div></div><div class=card>
 ${ty=='input'?`<input id=in-${k} placeholder="${esc(ph)}" maxlength=2048 autocapitalize=off autocorrect=off spellcheck=false>`:`<textarea id=in-${k} placeholder="${esc(ph)}" maxlength=20000></textarea>`}
 <div class=act><button class=btn data-scan=${k}>Analyse</button><span class=err id=err-${k}></span></div><div id=out-${k}></div></div>`}
function result(r){return `<div class=res><div><div class=ring style="background:conic-gradient(${COL[r.verdict]} ${r.score*3.6}deg,#262626 0)"><b>${r.score}%</b></div><div style="text-align:center;margin-top:8px"><span class="pill ${r.verdict}">${r.verdict}</span></div></div>
<div><h3>Why this verdict</h3><ul class=l>${r.reasons.map(x=>`<li>${esc(x)}</li>`).join('')}</ul>
<div class="sm mu">Model prediction: ML ${r.model.ml}% · rules ${r.model.rules}%. A statistical estimate, not a confirmed fact.</div>
<div class=intel><b class=sm>Verified threat intelligence: ${esc(r.intel.source)} (${r.intel.status.toUpperCase()})</b><div class="sm mu">${esc(r.intel.detail)}</div></div>
<h3 style="margin-top:14px">Recommended actions</h3><ul class=l>${r.actions.map(x=>`<li>${esc(x)}</li>`).join('')}</ul>
<button class=ghost onclick="dl(${r.id})">Download report</button></div></div>`}
async function dl(id){const r=await fetch('/api/report/'+id);const b=await r.blob(),a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=`scamshield-report-${id}.html`;a.click()}
document.addEventListener('click',async e=>{const b=e.target.closest('[data-scan]');if(!b)return;const k=b.dataset.scan,v=$('#in-'+k).value.trim();$('#err-'+k).textContent='';
 if(!v){$('#err-'+k).textContent='Enter something to analyse.';return}b.disabled=true;b.textContent='Analysing...';
 try{const r=await api('scan','POST',{kind:k,input:v});$('#out-'+k).innerHTML=result(r)}catch(x){$('#err-'+k).textContent=x.message}b.disabled=false;b.textContent='Analyse'});
function go(v){document.querySelector(`nav button[data-v=${v}]`).click()}
document.addEventListener('click',e=>{const g=e.target.closest('[data-go]');if(g)go(g.dataset.go)});
$('#nav').onclick=e=>{const v=e.target.dataset.v;if(!v)return;document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b===e.target));
 e.target.scrollIntoView({behavior:REDUCE?'auto':'smooth',block:'nearest',inline:'center'});
 document.querySelectorAll('.view').forEach(s=>s.classList.toggle('on',s.id==='v-'+v));if(v==='dash')dash().catch(()=>{});if(v==='hist')hist().catch(()=>{});window.scrollTo({top:0,behavior:'auto'})};
function tbl(rows){return rows.length?`<div class=tbl-wrap><table><tr><th>Type</th><th>Content</th><th>Verdict</th><th>Risk</th><th>When</th><th></th></tr>${rows.map(r=>`<tr><td>${r.kind.toUpperCase()}</td><td class=tr>${esc(r.input)}</td><td><span class="pill ${r.verdict}">${r.verdict}</span></td><td>${r.score}%</td><td class="sm mu">${esc(r.created)}</td><td><button class=ghost onclick="dl(${r.id})">Report</button></td></tr>`).join('')}</table></div>`:'<p class=mu>No scans yet. Run your first scan from the sidebar.</p>'}
function tick(){$('#clock').textContent=new Date().toLocaleTimeString([],{hour12:false})}
setInterval(tick,1000);tick();

/* 3D scene (Three.js), optional: page works without it */
const RED=0xff3d1f,WHITE=0xf4f4f4,GREEN=0x3ddc84,AMBER=0xffb020;
const T3={ready:false,mx:0,my:0,t0:performance.now()};
function initThree(){
  if(T3.ready||typeof THREE==='undefined')return;
  const host=$('#scene3d');
  try{
    T3.scene=new THREE.Scene();T3.scene.fog=new THREE.Fog(0x050505,16,40);
    T3.cam=new THREE.PerspectiveCamera(42,1,.1,100);T3.cam.position.set(0,5.5,14);
    T3.ren=new THREE.WebGLRenderer({antialias:true,alpha:true});T3.ren.setPixelRatio(Math.min(devicePixelRatio,innerWidth<600?1.5:2));
    host.insertBefore(T3.ren.domElement,host.firstChild);
    T3.scene.add(new THREE.AmbientLight(0xffffff,.35));
    const k=new THREE.DirectionalLight(0xffffff,.8);k.position.set(5,10,6);T3.scene.add(k);
    const p1=new THREE.PointLight(RED,1.6,28);p1.position.set(-5,3,5);T3.scene.add(p1);
    const geo=new THREE.PlaneGeometry(44,20,44,20);
    T3.mesh=new THREE.Mesh(geo,new THREE.MeshBasicMaterial({color:RED,wireframe:true,transparent:true,opacity:.22}));
    T3.mesh.position.set(0,2.5,-6);T3.scene.add(T3.mesh);T3.base=geo.attributes.position.array.slice();
    T3.cube=new THREE.Mesh(new THREE.BoxGeometry(1.6,1.6,1.6),new THREE.MeshBasicMaterial({color:WHITE,wireframe:true}));
    T3.cube.position.set(-6.2,4.2,-2);T3.scene.add(T3.cube);
    T3.barGroup=new THREE.Group();T3.barGroup.position.set(-4.2,0,0);T3.scene.add(T3.barGroup);
    T3.donutGroup=new THREE.Group();T3.donutGroup.position.set(4.8,2.4,0);T3.scene.add(T3.donutGroup);
    T3.gaugeGroup=new THREE.Group();T3.gaugeGroup.position.set(0,1.6,-2.5);T3.scene.add(T3.gaugeGroup);
    T3.ready=true;
  }catch(err){return}
  host.addEventListener('pointermove',e=>{const r=host.getBoundingClientRect();T3.mx=((e.clientX-r.left)/r.width-.5);T3.my=((e.clientY-r.top)/r.height-.5)});
  host.addEventListener('pointerleave',()=>{T3.mx=0;T3.my=0});
  const fitCam=()=>{const W=host.clientWidth,H=host.clientHeight;if(!W||!H)return;T3.ren.setSize(W,H);T3.cam.aspect=W/H;T3.cam.fov=W<600?64:42;T3.cam.updateProjectionMatrix()};
  fitCam();addEventListener('resize',fitCam);
  const loop=()=>{requestAnimationFrame(loop);
    const t=(performance.now()-T3.t0)*.001;
    const pos=T3.mesh.geometry.attributes.position,b=T3.base;
    for(let i=0;i<pos.count;i++){const x=b[i*3],y=b[i*3+1];pos.setZ(i,Math.sin(x*.35+t)*Math.cos(y*.35+t*.8)*1.1)}
    pos.needsUpdate=true;
    T3.cube.rotation.x=t*.5;T3.cube.rotation.y=t*.7;
    T3.cam.position.x+=((T3.mx*4)-T3.cam.position.x)*.05;T3.cam.position.y+=((5.5-T3.my*3)-T3.cam.position.y)*.05;T3.cam.lookAt(0,1.4,0);
    T3.donutGroup.rotation.y+=.005;T3.gaugeGroup.rotation.y=Math.sin(t*.6)*.25;
    T3.ren.render(T3.scene,T3.cam)};loop();
}
function buildBars(days){
  T3.barGroup.clear();if(!days.length)return;
  const max=Math.max(1,...days.map(d=>d[1]));
  days.forEach((d,i)=>{
    const total=d[1],bad=d[2],x=i*.62-(days.length*.62)/2+.3;
    const hT=Math.max(.05,total/max*5);
    const g=new THREE.Group();g.position.x=x;
    const bar=new THREE.Mesh(new THREE.BoxGeometry(.42,hT,.42),new THREE.MeshStandardMaterial({color:0x2a2a2a,metalness:.2,roughness:.5}));
    bar.position.y=hT/2;g.add(bar);
    if(bad>0){const hb=Math.max(.05,bad/max*5);const bm=new THREE.Mesh(new THREE.BoxGeometry(.44,hb,.44),new THREE.MeshStandardMaterial({color:RED,emissive:0x661206,emissiveIntensity:.7,metalness:.1,roughness:.4}));bm.position.y=hb/2;g.add(bm)}
    T3.barGroup.add(g);
  });
}
function buildDonut(s){
  T3.donutGroup.clear();
  const parts=[['SAFE',s.safe,GREEN],['SUSPICIOUS',s.suspicious,AMBER],['PHISHING',s.phishing,RED]];
  const total=parts.reduce((a,p)=>a+p[1],0);
  if(!total){const m=new THREE.Mesh(new THREE.TorusGeometry(1.2,.3,16,64),new THREE.MeshStandardMaterial({color:0x262626}));m.rotation.x=Math.PI/2;T3.donutGroup.add(m);return}
  let start=0;
  parts.forEach(([name,n,color])=>{
    if(!n)return;const arc=n/total*Math.PI*2;
    const shape=new THREE.Shape();const R=1.3,r=.7;
    shape.absarc(0,0,R,start,start+arc,false);shape.absarc(0,0,r,start+arc,start,true);
    const geo=new THREE.ExtrudeGeometry(shape,{depth:.45,bevelEnabled:true,bevelSize:.05,bevelThickness:.05,curveSegments:32});
    const m=new THREE.Mesh(geo,new THREE.MeshStandardMaterial({color,metalness:.2,roughness:.4,emissive:color,emissiveIntensity:.12}));
    m.rotation.x=-Math.PI/2;m.position.y=-.22;T3.donutGroup.add(m);start+=arc;
  });
  T3.donutGroup.rotation.x=.45;
}
function buildGauge(risk){
  T3.gaugeGroup.clear();
  const color=risk>=65?RED:risk>=35?AMBER:GREEN;
  const track=new THREE.Mesh(new THREE.TorusGeometry(1.4,.1,16,96,Math.PI*1.5),new THREE.MeshStandardMaterial({color:0x262626,roughness:.6}));
  track.rotation.z=Math.PI*.75;T3.gaugeGroup.add(track);
  const arc=Math.max(.01,risk/100*Math.PI*1.5);
  const fill=new THREE.Mesh(new THREE.TorusGeometry(1.4,.13,16,96,arc),new THREE.MeshStandardMaterial({color,emissive:color,emissiveIntensity:.5,roughness:.3}));
  fill.rotation.z=Math.PI*.75;T3.gaugeGroup.add(fill);
  const needle=new THREE.Mesh(new THREE.BoxGeometry(.05,1.1,.05),new THREE.MeshStandardMaterial({color:WHITE}));
  needle.position.y=.55;needle.rotation.z=Math.PI*.75-arc;T3.gaugeGroup.add(needle);
  T3.gaugeGroup.add(new THREE.Mesh(new THREE.SphereGeometry(.14,24,24),new THREE.MeshStandardMaterial({color:WHITE})));
}
function buildCharts(s,days){
  if(typeof Chart==='undefined')return;
  Object.values(charts).forEach(c=>c.destroy());Chart.defaults.color='#8c8c8c';Chart.defaults.font.family="'JetBrains Mono', monospace";
  const phone=innerWidth<600;
  charts.a=new Chart($('#c1'),{type:'line',data:{labels:days.map(d=>d[0].slice(5)),datasets:[
    {label:'Scans',data:days.map(d=>d[1]),borderColor:'#f4f4f4',backgroundColor:'#f4f4f41a',fill:true,tension:.3,pointRadius:0},
    {label:'Threats and suspicious',data:days.map(d=>d[2]),borderColor:'#ff3d1f',backgroundColor:'#ff3d1f',tension:.3,pointRadius:2}]},
    options:{maintainAspectRatio:false,responsive:true,animation:{duration:900},plugins:{legend:{labels:{boxWidth:10,font:{size:phone?10:12}}}},
      scales:{y:{beginAtZero:true,ticks:{precision:0,font:{size:phone?10:12}},grid:{color:'#262626'}},x:{grid:{display:false},ticks:{maxRotation:0,autoSkip:true,maxTicksLimit:phone?5:10,font:{size:phone?10:12}}}}}});
  charts.b=new Chart($('#c2'),{type:'doughnut',data:{labels:['Safe','Suspicious','Phishing'],
    datasets:[{data:[s.safe,s.suspicious,s.phishing],backgroundColor:['#3ddc84','#ffb020','#ff3d1f'],borderWidth:0}]},
    options:{maintainAspectRatio:false,responsive:true,cutout:'68%',animation:{duration:900},plugins:{legend:{position:phone?'right':'bottom',labels:{boxWidth:10,font:{size:phone?10:12}}}}}});
}
/* Dashboard is split into fetch (can run while the loading screen is still up) and render
   (runs only once the dashboard is visible, so Three.js/Chart.js can measure real sizes). */
async function loadDash(){const [s,h]=await Promise.all([api('stats'),api('history')]);return{s,h}}
function renderDash({s,h}){
  const t=s.total||0, pct=n=>t?Math.round(n/t*100):0;
  countTo('k1',t);countTo('k2',s.phishing);countTo('k3',s.safe);countTo('k4',s.suspicious);
  $('#b1').style.width='100%';$('#b2').style.width=pct(s.phishing)+'%';$('#b3').style.width=pct(s.safe)+'%';$('#b4').style.width=pct(s.suspicious)+'%';
  const recent=h.slice(0,20);
  const risk=recent.length?Math.round(recent.reduce((a,r)=>a+r.score,0)/recent.length):0;
  $('#gv').textContent=risk+'%';
  $('#lvl').textContent='LEVEL: '+(risk>=65?'HIGH':risk>=35?'ELEVATED':'LOW');
  $('#recent').innerHTML=tbl(h.slice(0,8));
  buildCharts(s,s.days);
  initThree();
  if(T3.ready){buildBars(s.days);buildDonut(s);buildGauge(risk)}
}
async function dash(){renderDash(await loadDash())}
async function hist(){$('#histbox').innerHTML=tbl(await api('history'))}
function addm(t,c){const d=document.createElement('div');d.className='m '+c;d.textContent=t;$('#chat').append(d);$('#chat').scrollTop=1e9}
async function send(){const t=$('#ci').value.trim();if(!t)return;$('#ci').value='';addm(t,'u');msgs.push({role:'user',content:t});
 try{const r=await api('chat','POST',{messages:msgs});msgs.push({role:'assistant',content:r.reply});addm(r.reply,'a')}catch(x){addm(x.message,'a')}}
$('#cs').onclick=send;$('#ci').onkeydown=e=>{if(e.key==='Enter')send()};
$('#asw').onclick=()=>{reg=!reg;$('#an').hidden=!reg;$('#ago').textContent=reg?'JACK IN: CREATE':'JACK IN';$('#asw').textContent=reg?'I already have an account':'Create an account';$('#at').textContent=reg?'> REGISTER NEW OPERATOR':'> AUTHENTICATE TO ENTER'};
$('#ago').onclick=async()=>{$('#aerr').textContent='';const b=$('#ago');b.disabled=true;
 try{const r=await api(reg?'register':'login','POST',{name:$('#an').value,email:$('#ae').value,password:$('#ap').value});csrf=r.csrf;$('#ap').value='';await boot()}
 catch(x){$('#aerr').textContent=x.message}b.disabled=false};
$('#ap').onkeydown=e=>{if(e.key==='Enter')$('#ago').click()};
/* Logout: end the server session, then replace the page with a clean load of "/".
   That load goes through the loading screen and lands on login (no dashboard, no stale JS state). */
$('#out').onclick=async()=>{try{await api('logout','POST')}catch(x){}location.replace('/')};
/* If the browser restores this page from the back/forward cache (e.g. Back after logout), re-verify. */
addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
let _rz;addEventListener('resize',()=>{clearTimeout(_rz);_rz=setTimeout(()=>Object.values(charts).forEach(c=>c.resize()),150)});

/* Boot: verify the session FIRST, with the loading screen up. Only then reveal login or dashboard.
   The dashboard data is fetched before reveal so it never shows empty/zeroed placeholders. */
async function boot(){
  setState('loading');
  const ctl=new AbortController(),to=setTimeout(()=>ctl.abort(),20000);
  try{
    const r=await fetch('/api/me',{cache:'no-store',credentials:'same-origin',signal:ctl.signal});
    if(!r.ok)throw new Error('Server returned '+r.status);
    const m=await r.json();
    csrf=m.csrf;
    if(!m.user){showAuth();return}
    $('#who').textContent=m.user.name;
    $('#feeds').textContent=(m.gsb?'Safe Browsing on':'Safe Browsing off')+' · '+(m.llm?'LLM assistant on':'Offline assistant');
    $('#botmode').textContent=m.llm?'Powered by Claude':'Running in offline knowledge mode';
    const data=await loadDash();
    setState('authed');
    renderDash(data);
  }catch(err){
    showAuth();
    if(err.status!==401)$('#aerr').textContent=err.name==='AbortError'?'The server took too long to respond. Refresh to try again.':'Could not load the app: '+err.message+'. Check the server is running and refresh.';
  }finally{clearTimeout(to)}
}
/* 'defer'red CDN scripts (Three.js, Chart.js) are guaranteed to have run by DOMContentLoaded */
if(document.readyState==='loading')addEventListener('DOMContentLoaded',boot);else boot();
</script></body></html>"""

init_db()
