# Security checks (core)

The 17 holes AI-built apps have most often. Here: how to spot each one and why it matters. Stack details live in `stacks/` (loaded only for the detected stack). Fix code lives in `fixes/S<n>.md` (loaded only when the user agrees to fix that check).

A finding counts only if you can finish **"[who] can [do what] to [whose data or money]"** from the code. If it depends on something you can't see (a dashboard setting, a deployed config), report "worth checking" with the exact thing to look at.

## S1. Secret keys in the code or in git 🔴
**Spot it.** Scanner hits for live keys (`sk_live_`, `sk-proj-`, `sk-ant-`, `AKIA`, `ghp_`, private keys, database URLs with a password, Supabase `service_role` JWTs), hard-coded fallbacks (`process.env.JWT_SECRET || "..."`), `.env` files tracked by git (`git ls-files | grep -i '\.env'`, also `git log --all --oneline -- .env`). Old commits count: a key deleted from the code is still in git history (the scanner checks it; deeper: `gitleaks git`). Telegram bot tokens (`123456789:AA…`) are secrets too.
**Why.** Anyone who sees the repo can use the key: spend your money, read the whole database, sign their own login tokens. Deleting the key doesn't stop this: over 64% of leaked keys still work years later. Only replacing (rotating) the key in the provider dashboard does.
**Not secrets:** Supabase anon key, Firebase web `apiKey`, Stripe `pk_` key, domain-restricted Maps keys. Their safety comes from S3 and dashboard restrictions.

## S2. Secret keys sent to the browser 🔴
**Spot it.** Env names with a public prefix (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`) holding a secret; secret clients created in browser code (`"use client"` files, React components, any Vite/CRA app with no server).
**Why.** Everything with these prefixes ships in the JavaScript every visitor downloads.

## S3. Database open to everyone 🔴
**Spot it.** Database rules in migrations or rules files that let anyone read or write; tables with no access rules at all. Details per stack: `stacks/supabase.md`, `stacks/firebase.md`. The live database can differ from the repo: run the live check. Also:
- Storage buckets holding private files set to public (S10).
- Postgres/Supabase views: they run with the owner's rights and skip RLS unless created `with (security_invoker = true)`.
- Databases on your own server (Postgres, MongoDB, Redis, Elasticsearch) reachable from the internet, often with no password. A Docker `ports: "27017:27017"` line opens the port past the firewall. See guides/server.md, phase 3.
**Why.** The public client key is in every browser. With open rules it can read, change or delete every row.

## S4. API routes with no login check 🔴/🟠
**Spot it.** Every server entry point (API routes, server actions, edge functions, Express routes) that reads or changes private data without a session check at the top, or with a check that doesn't verify anything (`jwt.decode` instead of `jwt.verify`). Server actions are public endpoints too. Login and signup routes are public by design (check them for S8 instead). Other doors with the same problem:
- Database functions callable through the API: Supabase `security definer` functions are reachable at `/rest/v1/rpc/<name>` and run with the owner's rights, skipping RLS. They need their own `auth.uid()` check, or `revoke execute ... from anon, authenticated`.
- `/admin` pages and admin API routes guarded only in the browser.
- Checks that fail open: `catch { return next() }`, `if (user && !user.isAdmin)` (no user at all passes), a missing env var that turns the check off.
- Bot admin commands that check `chat.id` or `username` instead of the sender (`message.from_user.id` in aiogram, `ctx.from.id` in grammY/Telegraf). In a group `chat.id` is the group, so every member passes; usernames can be changed and taken.
**Why.** Hiding a button doesn't protect the endpoint. Anyone can call it with curl.

## S5. Users can open other users' data 🟠
**Spot it.** A record loaded by an id from the URL or body with no owner filter (`findUnique({ where: { id } })`, an admin/service client with `.eq('id', params.id)`), or a read rule that lets every logged-in user read every row.
**Why.** User A changes `/invoices/41` to `/42` and sees user B's invoice.

## S6. Trusting what the browser says 🟠
**Spot it.** The server takes `price`, `amount`, `role`, `isAdmin`, `plan`, `credits`, `userId` from the request; `data: req.body` written straight to the database; admin pages protected only in a React component; users allowed to update their own `role`/`plan` column. Telegram Mini Apps: the server takes the user from `initDataUnsafe` (or from `initData` without checking its `hash`). The server must verify the raw `initData` string with the bot token and check `auth_date` is fresh; otherwise anyone opens the app in a browser and claims any Telegram id.
**Why.** Anyone can edit the request in DevTools and pay $0.01 or set `role: "admin"`.

## S7. Payments not verified 🔴
**Spot it.** Payment webhooks without a signature check; the body parsed as JSON before verifying; premium unlocked in the browser (a success page with `?success=true` that updates the plan).
**Why.** Anyone can send a fake "payment succeeded" event or open the success URL and get the paid plan.

## S8. No limits on expensive or sensitive actions 🟡 (🟠 for AI)
**Spot it.** No rate limit or per-user cap on AI endpoints, email/SMS sending, login, signup, password reset, OTP, uploads, public forms. SMS and OTP sending need their own limit per phone number and per IP, plus a cap on wrong-code attempts. Hard spend caps can't be set in code: ask the owner to set them in the provider dashboard (OpenAI, Anthropic, Google Cloud/Gemini, the SMS gateway).
**Why.** A bot runs up your AI bill overnight (a stolen Gemini key cost one developer $82,314 in two days), guesses passwords, sends spam from your domain, or uses your "send code" button as an SMS bomber that empties the SMS balance.

## S9. Unsafe HTML and code execution 🟠
**Spot it.** `dangerouslySetInnerHTML`, `v-html`, `{@html}`, `.innerHTML =`, `eval(`, `new Function(`, Markdown with raw HTML, `exec` with user input, SQL built from strings (`$queryRawUnsafe`, template literals). A finding needs user- or AI-controlled text reaching the sink; static HTML and JSON-LD from your own object are fine.
**Why.** Other users' browsers run the attacker's script (session theft), or your server runs their SQL/commands.

## S10. File uploads 🟡
**Spot it.** No size or type limit; the user's file name used on disk; public buckets or public folders holding private files (IDs, invoices).
**Why.** Private documents become downloadable by link (the Tea app leaked ~13,000 selfies and ID photos from an open bucket); someone uploads a huge file or an HTML page served from your domain.
💡 **Collect less.** Passport scans, ID photos, national ids (PINFL, SNILS, SSN): ask for them only if a law or a real process needs them. If you must, keep them in a private bucket and delete them when no longer needed. What you don't store can't leak.

## S11. AI features 🟡/🟠
**Spot it.** Secrets, internal URLs or logins in system prompts; AI tools that can write data or send things, fed with user or web text; model output passed to `eval`, SQL, shell or raw HTML.
**Why.** Prompt injection makes the AI act for the attacker, and system prompts can always be extracted.

## S12. Leftover debug and test doors 🟡 (🔴 if it grants access)
**Spot it.** `/api/debug`, `/api/seed`, `/admin/setup` without a server check; routes that return `process.env`; hard-coded test accounts (`admin@admin.com`); stack traces or SQL errors sent to the browser. Also:
- Weak or default signing secrets for JWT and sessions (`secret`, `supersecretkey`, `changeme`, `your-secret`): 🔴, anyone can sign an admin token. Invicti found `supersecretkey` in 1,182 of 20,656 generated apps.
- API docs (Swagger UI, `/docs`, `/api-docs`) public in production: 💡 for a public API, 🟡 if they list admin or internal routes.
- Default logins on admin panels and databases (`admin`/`admin`, an unchanged Grafana, pgAdmin or Mongo Express password).
Test credentials inside test files are fine.
**Why.** Attackers scan for these paths and default secrets automatically.

## S13. Vulnerable packages 🟡
**Spot it.** `npm audit --omit=dev` (or pnpm/yarn/pip-audit): report only critical/high in packages used at runtime. No lockfile. Packages the AI suggested that don't exist (it invents names), or look-alikes of popular ones: fake `node-telegram-bot-api` clones added the attacker's SSH key to `~/.ssh/authorized_keys`. For each unfamiliar runtime dependency check age, downloads and repo: `npm view <pkg> time.created repository.url` and weekly downloads on npmjs.com (PyPI: pypistats.org). Days old, a few downloads and a name one letter off a popular package: 🔴 lead, ask before running anything. Also flag `postinstall` scripts in unfamiliar packages.
**Why.** Bots exploit known holes in old packages.

## S14. Headers, CORS and HTTPS 💡 (🟠 for credentialed CORS)
**Spot it.** Any origin allowed (`*`, `origin: true`, the request origin reflected) **together with** credentials on an API that uses cookies. If auth uses a Bearer header and no cookies, there is no attack path: 💡 at most. Missing security headers are hardening only.
**Why.** Credentialed CORS that trusts any site lets another website act as the logged-in user.

## S15. Account flows 🟠 (🔴 if a stranger can take over accounts)
**Spot it.**
- Changing the password or email doesn't ask for the current password (or a fresh login). Supabase: `auth.updateUser({ password })` with "Secure password change" off.
- 2FA checked only in the browser: the API hands out the session before the code is verified, or the "verify code" step can be skipped by calling the next endpoint.
- Password reset tokens that never expire, work more than once, or can be guessed (`Math.random()`, a user id or timestamp in the link); reset links built from the request `Host` header.
- Signup open on an app meant for invited users only (a public signup route, or Supabase Auth "Allow new users to sign up" on).
**Why.** One stolen session or guessed reset link becomes a permanent takeover: the attacker changes the email and password, and the owner can't get back in.

## S16. Money and race conditions 🟠
**Spot it.**
- Balance, credits, bonuses or stock read in code, changed, and written back (`credits: user.credits - 1`, `balance = balance + amount` in JavaScript). Two requests at the same moment both pass the "enough credits?" check.
- "Claim bonus", promo codes, referral rewards and free trials without a unique constraint on (user, reward). The check "already claimed?" runs before the insert, so 20 fast taps make 20 claims.
- Payment webhooks that add credits without saving the provider's payment id under a unique constraint. Providers resend webhooks on purpose (Stripe, YooKassa, Payme all retry), so one payment tops up twice.
**Why.** Real money, and it never shows up when you test by hand: only when someone sends 20 requests in a second.

## S17. The AI agent and production 🔴/🟡
**Spot it.**
- Agent and MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings*.json`) with real keys or a database URL written in, instead of `${ENV_VAR}`. Committed to git: 🔴 like any S1 key.
- The coding agent has the production database password, or an MCP server points at production with write access. Worth checking: ask the owner which database the agent's connection string points to.
- No separate dev database; no backups, or backups never restored once (🟡, owner checklist).
**Why.** One wrong agent command deletes the live data: Replit's agent wiped SaaStr's production database during a code freeze. Keys in MCP configs leak like any other: GitGuardian counted 24,008 secrets in public MCP config files.

## Only the owner can check (add to the report checklist when relevant)
- Every leaked key rotated in the provider dashboard (Telegram bot token: @BotFather → /revoke).
- Hard spending limits set at every paid provider: AI (OpenAI, Anthropic, Google Cloud), SMS gateway, hosting.
- Production env vars set in the hosting dashboard, not the repo.
- Backups on, and restored once into a test database to prove they work. The coding agent connects only to a dev database.
