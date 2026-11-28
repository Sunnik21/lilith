#!/usr/bin/env python3
"""Builds a fake 'vibecoded' app in a temp folder and checks the scanner finds the holes.

Fake keys are assembled at runtime so this repo never contains strings that
look like real secrets (and GitHub push protection stays quiet).
Run: python3 tests/test_scan.py
"""
import base64
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.join(HERE, "..", "skills", "lilith", "scripts", "lilith_scan.py")


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


def fake(prefix, n=40):
    return prefix + ("A1b2C3d4E5" * 10)[:n]


SERVICE_JWT = "eyJ" + b64({"alg": "HS256"})[3:] + "." + b64({"iss": "supabase", "role": "service_role", "ref": "abcdefghijklmnop"}) + "." + "s1gnatureS1gnatureS1gnature"
TG_TOKEN = "70412" + "38866:" + "AA" + ("A1b2C3d4E5" * 4)[:33]
ANON_JWT = "eyJ" + b64({"alg": "HS256"})[3:] + "." + b64({"iss": "supabase", "role": "anon", "ref": "abcdefghijklmnop"}) + "." + "s1gnatureS1gnatureS1gnature"

BAD_APP = {
    "package.json": json.dumps({"dependencies": {"next": "15.0.0", "@supabase/supabase-js": "2", "openai": "4", "stripe": "16"}}),
    ".gitignore": "node_modules\n",
    ".env": f"OPENAI_API_KEY={fake('sk-' + 'proj-')}\nSUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
    ".env.example": "OPENAI_API_KEY=\n",
    "lib/ai.ts": "const key = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n",
    "components/Chat.tsx": '"use client";\nimport OpenAI from "openai";\nconst openai = new OpenAI({ apiKey: k, dangerouslyAllowBrowser: true });\nconsole.log("hi");\nexport default function Chat(){ return <div dangerouslySetInnerHTML={{__html: msg}} /> }\n',
    "lib/supabaseAdmin.ts": f'export const admin = createClient(url, "{SERVICE_JWT}");\n',
    "lib/supabase.ts": f'export const supabase = createClient(url, "{ANON_JWT}");\n',
    "lib/stripe.ts": f'const stripe = new Stripe("{fake("sk_" + "live_", 30)}");\n',
    "app/api/notes/route.ts": "export async function POST(req){ const b = await req.json(); await supabase.from('notes').insert(b); return Response.json({ok:true}) }\n",
    "app/api/stripe/webhook/route.ts": "export async function POST(req){ const event = await req.json(); if(event.type==='checkout.session.completed'){ await grantPro(event) } }\n",
    "app/api/chat/route.ts": "import OpenAI from 'openai';\nexport async function POST(req){ const s = await auth(); const r = await openai.chat.completions.create({}); }\n",
    "app/api/seed/route.ts": "export async function GET(){ await db.user.create({ data: { email: 'admin@admin.com', password: 'admin123' } }) }\n",
    "supabase/migrations/001.sql": "create table public.notes (id uuid primary key, user_id uuid, body text);\ncreate policy \"anyone\" on public.notes for all using (true) with check (true);\n",
    "firestore.rules": "service cloud.firestore { match /databases/{db}/documents { match /{d=**} { allow read, write: if true; } } }\n",
    "app/page.tsx": "export default function P(){ return <section><p>FEATURES</p><h1>John Doe loves it</h1><button onClick={() => {}}>Go</button></section> }\n// TODO: real data\n",
    "README.md": "# Welcome to your Lovable project\n",
    # server-side patterns added with the benchmark (written differently from bench fixtures)
    "server/lib/session.ts": "import jwt from 'jsonwebtoken';\nexport function readUser(t){ return jwt.decode(t) }\n",
    "server/lib/settings.ts": "export const signingKey = process.env.SESSION_SECRET ?? 'dev-session-key-123';\n",
    "server/routes/profile.js": "router.put('/profile/:id', requireAuth, async (req,res)=>{ await db.profile.update({ where: { id: req.params.id }, data: req.body }) })\n",
    "server/routes/files.js": "const up = multer();\nrouter.post('/files', requireAuth, up.single('f'), (req,res)=>res.json({}))\n",
    "server/errors.js": "app.use((e, req, res, next) => res.status(500).send({ message: e.message, stack: e.stack }))\n",
    "server/cors.ts": "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\nres.setHeader('Access-Control-Allow-Credentials', 'true');\n",
    "app/api/pay/route.ts": "export async function POST(req){ const s = await getCurrentUser(); const { amount } = await req.json(); await stripe.checkout.sessions.create({ line_items: [{ price_data: { currency: 'eur', unit_amount: amount,\n product_data: {name:'x'} } }] }) }\n",
    "supabase/migrations/002.sql": "create table public.invoices (id uuid, user_id uuid);\nalter table public.invoices enable row level security;\ncreate policy \"members\" on public.invoices for select to authenticated using (true);\n",
    # S15-S17 and the extended S1/S4/S6/S8/S12 patterns
    "bot/admin.py": f"BOT_TOKEN = '{TG_TOKEN}'\nasync def ban(message):\n    if message.chat.id == ADMIN_ID:\n        await do_ban()\n",
    "server/lib/token.js": "export const sign = (p) => jwt.sign(p, 'supersecretkey');\n",
    "config/app.yml": "jwt_secret: changeme\n",
    "server/docs.js": "app.use('/docs', swaggerUi.serve, swaggerUi.setup(spec));\n",
    "supabase/migrations/003.sql": "create view public.all_invoices as select * from public.invoices;\ncreate function public.add_credits(uid uuid, n int) returns void language sql security definer as $$ update profiles set credits = credits + n where id = uid $$;\n"
                                   "revoke execute on function public.add_credits from anon;\ncreate policy \"own\" on public.invoices for update using (auth.uid() = user_id);\n",
    "components/MiniApp.tsx": '"use client";\nconst u = window.Telegram.WebApp.initDataUnsafe.user;\nfetch("/api/me", { method: "POST", body: JSON.stringify({ id: u.id }) });\n',
    "app/api/bonus/route.ts": "export async function POST(req){ const user = await getUser(); await db.user.update({ where: { id: user.id }, data: { credits: user.credits + 10 } }) }\n",
    "app/api/payme/webhook/route.ts": "export async function POST(req){ verifySignature(req); const e = await req.json(); await db.user.update({ where: { id: e.userId }, data: { balance: { increment: e.amount } } }) }\n",
    "app/api/reset/route.ts": "export async function POST(req){ const resetToken = Math.random().toString(36).slice(2); await sendResetEmail(resetToken) }\n",
    "app/api/send-code/route.ts": "export async function POST(req){ const { phone } = await req.json(); await eskiz.send(phone, code) }\n",
    ".cursor/mcp.json": json.dumps({"mcpServers": {"db": {"command": "npx", "args": ["-y", "pg-mcp", "postgres://admin:" + "Pr0dPassw0rd" + "@db.prod.internal:5432/app"],
                                                         "env": {"SUPABASE_ACCESS_TOKEN": fake("sbp_", 40)}}}}),
}

CLEAN_APP = {
    "package.json": json.dumps({"dependencies": {"next": "15.0.0", "@supabase/ssr": "0.5"}}),
    "package-lock.json": "{}",
    ".gitignore": "node_modules\n.env*\n!.env.example\n",
    ".env.example": "SUPABASE_URL=\nSUPABASE_ANON_KEY=\n",
    "app/api/notes/route.ts": "export async function POST(req){ const { data: { user } } = await supabase.auth.getUser(); if(!user) return new Response('no',{status:401}); await supabase.from('notes').insert({ user_id: user.id }); }\n",
    "supabase/migrations/001.sql": "create table public.notes (id uuid primary key, user_id uuid);\nalter table public.notes enable row level security;\ncreate policy \"own\" on public.notes for select to authenticated using ((select auth.uid()) = user_id);\n",
    "README.md": "# Notes app\n",
    "app/layout.tsx": "export default function L(){ return <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: JSON.stringify(schema) }} /> }\n",
    "__tests__/login.test.ts": "it('logs in', async () => { await login({ email: 'a@b.co', password: 'password123' }) })\n",
    "app/api/auth/login/route.ts": "export async function POST(req){ const r = await ratelimit.limit(ip); const { email, password } = await req.json(); await supabase.auth.signInWithPassword({ email, password }); }\n",
    "app/api/admin/plan/route.ts": "export async function POST(req){ const a = await requireAdmin(); await supabaseAdmin.from('profiles').update({ plan: 'pro' }).eq('id', a.id) }\n",
    "middleware.ts": "const ALLOWED_ORIGINS = ['https://app.example.org'];\nif (ALLOWED_ORIGINS.includes(origin)) { res.headers.set('Access-Control-Allow-Origin', origin); res.headers.set('Access-Control-Allow-Credentials', 'true') }\n",
    "supabase/migrations/002.sql": "create table public.contact (id uuid, email text);\nalter table public.contact enable row level security;\ncreate policy \"send\" on public.contact for insert to anon with check (true);\n",
    "supabase/migrations/003.sql": "create view public.my_notes with (security_invoker = true) as select * from public.notes;\ncreate function public.my_count() returns int language sql security definer set search_path = '' as $$ select count(*) from public.notes where user_id = auth.uid() $$;\n",
    ".mcp.json": json.dumps({"mcpServers": {"supabase": {"command": "npx", "args": ["-y", "@supabase/mcp-server-supabase"],
                                                         "env": {"SUPABASE_ACCESS_TOKEN": "${SUPABASE_ACCESS_TOKEN}"}}}}),
    "app/api/use-credit/route.ts": "export async function POST(req){ const { data: { user } } = await supabase.auth.getUser(); if(!user) return new Response('no',{status:401}); await prisma.profile.updateMany({ where: { id: user.id, credits: { gte: 1 } }, data: { credits: { decrement: 1 } } }) }\n",
    "app/api/stripe/webhook/route.ts": "export async function POST(req){ const event = stripe.webhooks.constructEvent(await req.text(), sig, secret); await db.payment.create({ data: { providerPaymentId: event.id } }); await db.user.update({ where: { id: uid }, data: { credits: { increment: 10 } } }) }\n",
    "bot/admin.py": "async def ban(message):\n    if message.from_user.id in ADMIN_IDS:\n        await do_ban()\n",
    # look-alikes that must stay quiet (review regressions)
    "server/game.js": "export function hit(p){ p.points += 1; p.stars += 1; return p.save() }\n",
    "server/nlp.py": "import random\ntokens = random.choice(vocab)\n",
    ".claude/settings.json": json.dumps({"apiKeyHelper": "~/.claude/get-key.sh", "env": {"TOKEN_URL": "https://auth.example.org/token"}}),
    "public/assets/env-settings-prod.js": "export const mode = 'prod';\n",
}


# A CLI repo with a gitignored scratch folder: ignored folders are skipped, a local .env and new files are not.
IGNORED_APP = {
    "package.json": json.dumps({"name": "tool", "bin": {"tool": "bin/tool.mjs"}}),
    "package-lock.json": "{}",
    ".gitignore": ".env\nscratch/\n",
    "bin/tool.mjs": "export const run = () => 1;\n",
    "tools/check.py": "def check() -> int:\n    return 1\n",
    "fixtures/expected.json": json.dumps({"bugs": [{"check": "S2", "note": "NEXT_PUBLIC_OPENAI_API_KEY in the bundle"}]}),
}
IGNORED_APP_LOCAL = {
    "scratch/copy/pay.ts": f"export const key = '{fake('sk_' + 'live_', 30)}';\n",
    "new/pay.ts": f"export const key = '{fake('sk_' + 'live_', 30)}';\n",
    ".env": f"VITE_OPENAI_API_KEY={fake('sk-' + 'proj-')}\n",
}


def check_ignored_app(failures):
    """Gitignored folders are skipped and reported; the stack is named; JSON manifests are not criticals."""
    with tempfile.TemporaryDirectory() as root:
        write_app(root, IGNORED_APP)
        write_app(root, IGNORED_APP_LOCAL, commit=False)
        data = run_json(root)
        leads = data["findings"]
        if any(x["file"].startswith("scratch/") for x in leads):
            failures.append("ignored app: leads from a gitignored folder")
        if "scratch/" not in data.get("skipped_ignored", []):
            failures.append("ignored app: skipped gitignored folder not reported")
        if not any(x["file"] == "new/pay.ts" and x["check"] == "S1" for x in leads):
            failures.append("ignored app: untracked (not ignored) file was not scanned")
        if not any(x["file"] == ".env" and x["check"] == "S2" and x["severity"] == "critical" for x in leads):
            failures.append("ignored app: gitignored .env must still be checked for public-prefixed secrets")
        if any(x["file"].endswith("expected.json") and x["severity"] in ("critical", "high") for x in leads):
            failures.append("ignored app: env name inside a JSON data file flagged as critical/high")
        for name in ("Node CLI", "Python"):
            if name not in data["stack"]:
                failures.append(f"ignored app: stack does not name {name}: {data['stack']}")
        brief = subprocess.run([sys.executable, SCANNER, root], capture_output=True, text=True, check=True).stdout
        if "Skipped (gitignored): scratch/" not in brief:
            failures.append("ignored app: brief output does not list skipped folders")


def check_history(root, failures):
    """A key committed and then deleted is still found in git history, masked, as S1 high."""
    key = fake("sk-" + "ant-", 40)
    path = os.path.join(root, "lib", "old.ts")
    write_app(root, {"lib/old.ts": f"const k = '{key}';\n"})
    os.remove(path)
    write_app(root, {}, commit=True)
    leads = run(root)
    if not any(x["check"] == "S1" and x["severity"] == "high" and "git history" in x["note"] and x["file"] == "lib/old.ts" for x in leads):
        failures.append("history: deleted key in an old commit not reported")
    if key in json.dumps(leads):
        failures.append("history: key printed unmasked")


# Telegram bot + Mini App (grammY + Vite) and an aiogram bot, written the way AI tools write them.
TG_BAD = {
    "package.json": json.dumps({"dependencies": {"grammy": "1", "@telegram-apps/sdk": "2", "vite": "5"}}),
    "package-lock.json": "{}",
    ".gitignore": ".env\n",
    "requirements.txt": "aiogram==3.28.2\n",
    "bot/index.ts": "import { Bot, webhookCallback } from 'grammy';\napp.use('/tg', webhookCallback(bot, 'express'));\n",
    "bot/main.py": "SimpleRequestHandler(dispatcher=dp, bot=bot).register(app, path='/webhook')\n",
    "src/api.ts": "export const send = (t) => fetch(`https://api.telegram.org/bot${TOKEN}/sendMessage`, { method: 'POST' });\n",
    "src/Shop.tsx": "export function Buy(){ WebApp.openInvoice(url, (status) => { if (status === 'paid') fetch('/api/grant', { method: 'POST' }) }) }\n",
    "server/auth.ts": "export function me(req){ const initData = req.headers['x-init-data']; const p = new URLSearchParams(initData); return JSON.parse(p.get('user')) }\n",
    "server/pay.ts": "bot.on('message:successful_payment', async (ctx) => { await db.user.update({ where: { tgId: ctx.from.id }, data: { premium: true } }) });\n",
    "server/files.ts": "export const link = (path) => ({ url: `https://api.telegram.org/file/bot${process.env.BOT_TOKEN}/${path}` });\n",
}
TG_CLEAN = {
    "package.json": json.dumps({"dependencies": {"grammy": "1"}}),
    "package-lock.json": "{}",
    ".gitignore": ".env\n",
    "requirements.txt": "aiogram==3.28.2\n",
    "bot/index.ts": "app.use('/tg', webhookCallback(bot, 'express', { secretToken: process.env.WEBHOOK_SECRET }));\n",
    "bot/main.py": "SimpleRequestHandler(dispatcher=dp, bot=bot, secret_token=SECRET).register(app, path='/webhook')\n",
    "server/auth.ts": "export function me(req){ const initData = req.headers['x-init-data']; const s = createHmac('sha256', 'WebAppData').update(token).digest(); if (old(p.get('auth_date'))) return null; }\n",
    "server/pay.ts": "bot.on('message:successful_payment', async (ctx) => { await db.payment.create({ data: { chargeId: ctx.message.successful_payment.telegram_payment_charge_id } }) });\n",
}


def check_telegram(failures):
    """Telegram stack is named; webhook secrets, initData, token in the browser, Stars delivery are leads."""
    with tempfile.TemporaryDirectory() as root:
        write_app(root, TG_BAD)
        data = run_json(root)
        f = data["findings"]
        if "Telegram" not in data["stack"]:
            failures.append(f"telegram: stack does not name Telegram: {data['stack']}")
        for check, sev, text in [("S4", "high", "bot/index.ts"), ("S4", "high", "bot/main.py"),
                                 ("S2", "critical", "src/api.ts"), ("S7", "medium", "Shop.tsx"),
                                 ("S6", "high", "server/auth.ts"), ("S16", "medium", "server/pay.ts"),
                                 ("S2", "medium", "server/files.ts")]:
            if not any(x["check"] == check and x["severity"] == sev and text in x["file"] for x in f):
                failures.append(f"telegram: expected {check} {sev} '{text}'")
    with tempfile.TemporaryDirectory() as root:
        write_app(root, TG_CLEAN)
        serious = [x for x in run(root) if x["severity"] in ("critical", "high", "medium")]
        if serious:
            failures.append("telegram clean: unexpected leads " + json.dumps(serious))


def write_app(root, files, commit=True):
    for rel, content in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(content)
    if commit:
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        subprocess.run(["git", "init", "-q", root], check=True)
        subprocess.run(["git", "-C", root, "add", "-A", "-f"], check=True)
        subprocess.run(["git", "-C", root, "commit", "-qm", "init"], check=True, env=env)


def run_json(root, *extra):
    out = subprocess.run([sys.executable, SCANNER, root, "--json", *extra], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def run(root):
    return run_json(root)["findings"]


def main():
    failures = []
    with tempfile.TemporaryDirectory() as bad:
        write_app(bad, BAD_APP)
        f = run(bad)
        def has(check, sev=None, text=""):
            return any(x["check"] == check and (sev is None or x["severity"] == sev) and text in (x["file"] + x["note"]) for x in f)
        expect = [
            ("S1", "critical", ".env"),                      # committed env file
            ("S1", "critical", "service_role"),              # hard-coded service role
            ("S1", "critical", "Stripe live"),
            ("S1", "medium", ".gitignore"),
            ("S2", "critical", "NEXT_PUBLIC_OPENAI_API_KEY"),
            ("S2", "critical", "Chat.tsx"),
            ("S3", "critical", "001.sql"),
            ("S3", "high", "notes"),
            ("S3", "critical", "firestore.rules"),
            ("S4", "high", "api/notes"),
            ("S7", "critical", "webhook"),
            ("S8", "medium", "api/chat"),
            ("S9", "medium", "dangerouslySetInnerHTML"),
            ("S12", "medium", "seed"),
            ("C1", "cleanup", "Chat.tsx"),
            ("C2", "cleanup", "page.tsx"),
            ("C3", "cleanup", "page.tsx"),
            ("C8", "info", "README"),
            ("S4", "critical", "session.ts"),            # jwt.decode without verify
            ("S1", "high", "settings.ts"),               # hard-coded fallback secret
            ("S5", "high", "profile.js"),                # id from URL, no owner filter
            ("S6", "high", "profile.js"),                # data: req.body
            ("S10", "medium", "files.js"),               # multer with no limits
            ("S12", "medium", "errors.js"),              # stack trace in response
            ("S14", "high", "cors.ts"),                  # reflected origin + credentials
            ("S6", "high", "api/pay"),                   # amount from the request
            ("S3", "medium", "every logged-in user"),    # select to authenticated using (true)
            ("S1", "critical", "Telegram bot token"),
            ("S4", "medium", "admin.py"),                # admin check on chat.id
            ("S12", "critical", "token.js"),             # jwt.sign with a default secret
            ("S12", "critical", "app.yml"),              # jwt_secret: changeme
            ("S12", "info", "docs.js"),                  # Swagger UI served
            ("S3", "medium", "all_invoices"),            # view without security_invoker
            ("S4", "medium", "add_credits"),             # security definer function, no auth check
            ("S6", "medium", "MiniApp.tsx"),             # initDataUnsafe sent to the server
            ("S16", "high", "api/bonus"),                # read-modify-write of credits
            ("S16", "medium", "payme"),                  # webhook adds balance, no payment id kept
            ("S15", "medium", "api/reset"),              # reset token from Math.random
            ("S8", "medium", "send-code"),               # SMS sending without a limit
            ("S17", "critical", ".cursor/mcp.json"),     # literal token in a committed MCP config
            ("S17", "critical", "database"),             # database URL with password in an MCP config
        ]
        for check, sev, text in expect:
            if not has(check, sev, text):
                failures.append(f"bad app: expected {check} {sev} '{text}'")
        # read plan names the files to read for S3, S4 and S7
        data = run_json(bad)
        plan = {e["file"]: e["checks"] for e in data["read_plan"]}
        for path, check in [("supabase/migrations/001.sql", "S3"), ("firestore.rules", "S3"),
                            ("app/api/notes/route.ts", "S4"), ("app/api/stripe/webhook/route.ts", "S7")]:
            if check not in plan.get(path, []):
                failures.append(f"read plan: expected {path} for {check}, got {plan.get(path)}")
        if data["read_plan"][0]["file"] in ("README.md", "package.json"):
            failures.append("read plan: least suspicious file ranked first")
        if data["size"]["class"] != "small" or data["size"]["files"] < 10:
            failures.append(f"size: unexpected {data['size']}")
        capped = run_json(bad, "--plan-limit", "3")
        if len(capped["read_plan"]) != 3 or capped["read_plan_left_out"] < 1:
            failures.append("read plan: --plan-limit not applied")
        brief = subprocess.run([sys.executable, SCANNER, bad], capture_output=True, text=True, check=True).stdout
        if "Read plan" not in brief or "console.log/debugger in" not in brief or "\n\n" in brief:
            failures.append("brief output: missing read plan, grouped cleanup, or has blank lines")
        if any(x["check"] == "S4" and x["file"] == "app/api/send-code/route.ts" for x in f):
            failures.append("bad app: send-code is public by design, not an S4 lead")
        if any(x["check"] == "S1" and x["file"] == ".cursor/mcp.json" for x in f):
            failures.append("bad app: MCP config secrets belong to S17, not repeated as S1")
        if "Pr0dPassw0rd" in json.dumps(f) or TG_TOKEN in json.dumps(f):
            failures.append("bad app: secret printed unmasked (MCP / Telegram)")
        check_history(bad, failures)
        # anon key must not be flagged as a secret
        if any("supabase.ts" in x["file"] and x["check"] == "S1" for x in f):
            failures.append("bad app: anon key wrongly flagged")
        # secrets must be masked
        raw = json.dumps(f)
        if fake("sk_" + "live_", 30) in raw or SERVICE_JWT in raw:
            failures.append("bad app: secret printed unmasked")
    with tempfile.TemporaryDirectory() as clean:
        write_app(clean, CLEAN_APP)
        f = run(clean)
        serious = [x for x in f if x["severity"] in ("critical", "high", "medium")]
        if serious:
            failures.append("clean app: unexpected leads " + json.dumps(serious))
    check_ignored_app(failures)
    check_telegram(failures)
    if failures:
        print("FAIL\n" + "\n".join(failures))
        sys.exit(1)
    print(f"OK: {len(expect)} expected leads found, read plan names S3/S4/S7 files, anon key ignored, secrets masked, clean app has no serious leads, gitignored folders skipped")


if __name__ == "__main__":
    main()
