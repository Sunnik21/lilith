# Telegram details (load when the scanner detects a Telegram bot or Mini App)

## S1 / S2: the bot token
- Format `123456789:AA…`. It lives only in server env. Whoever has it controls the bot: reads every chat it is in, messages all its users, points the webhook at their own server.
- File links `https://api.telegram.org/file/bot<token>/<path>` contain the token. Never send them to the browser or to users: download on the server, then serve the file yourself.
- `api.telegram.org/bot…` called from Mini App code means the token is in the bundle (🔴).
- Leaked: @BotFather → /revoke, set the new token in env, call `setWebhook` again.

## S4: who really sent this update
- **Webhook without a secret** 🟠: anyone who finds the URL can POST fake updates: an "admin" sending /ban, a fake `successful_payment`. Fix: pass `secret_token` (1–256 chars, `A-Z a-z 0-9 _ -`) to `setWebhook` and reject requests whose `X-Telegram-Bot-Api-Secret-Token` header doesn't match. aiogram: `SimpleRequestHandler(dispatcher=dp, bot=bot, secret_token=SECRET)`. Telegraf: `bot.launch({ webhook: { domain, secretToken } })`. grammY: the `secretToken` option of `webhookCallback`. Long polling has no webhook to protect.
- **Admin commands** (more in core S4): check `message.from_user.id` (aiogram) / `ctx.from.id` (grammY, Telegraf) against an id list from env. Not `chat.id` (in a group that is the group), not `username` (it can be changed and taken), and a hidden command protects nothing (anyone can type /admin).
- **Inline buttons:** `callback_data` comes back from the user's app, and a modified client can send any value. Before acting on `approve:1234` or `delete:55`, check this user may do it (S5).
- **Login with Telegram on a website:** never take `id` from the query string as is. Legacy widget (`telegram-widget.js`, fields `id … auth_date hash`): the server checks `hash` = HMAC-SHA256 of the data-check-string, keyed with SHA256(bot token), and that `auth_date` is fresh. The newer OIDC login: verify the `id_token` against Telegram's JWKS and check `iss`, `aud`, `exp`.

## S6: Mini Apps (the most common Telegram hole)
`initDataUnsafe` is for display only: anyone can open the app in a browser and claim any id. The browser sends the raw `Telegram.WebApp.initData` string (e.g. `Authorization: tma <initData>`); the server checks it:
```ts
import { createHmac, timingSafeEqual } from "node:crypto";
export function verifyInitData(raw: string, botToken: string, maxAgeSec = 3600) {
  const params = new URLSearchParams(raw);
  const hash = params.get("hash") ?? "";
  params.delete("hash");
  const dataCheckString = [...params].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join("\n");
  const secret = createHmac("sha256", "WebAppData").update(botToken).digest();
  const expected = createHmac("sha256", secret).update(dataCheckString).digest("hex");
  if (hash.length !== expected.length || !timingSafeEqual(Buffer.from(hash), Buffer.from(expected))) return null;
  if (Date.now() / 1000 - Number(params.get("auth_date")) > maxAgeSec) return null;
  return JSON.parse(params.get("user") ?? "null");   // trust this id only now
}
```
Python (aiogram): `safe_parse_webapp_init_data(token=BOT_TOKEN, init_data=raw)` raises `ValueError` when the hash is wrong; then check `auth_date` yourself.
- Telegram sets no maximum age for `auth_date`: pick one (an hour to a day) and reject older data, or verify once and issue your own session.
- `start_param` (deep links, referral codes) is user input, not proof (S6, S16).

## S7: Telegram Stars and payments
- Deliver only after the bot receives the `successful_payment` update (Telegram's own rule). The Mini App `openInvoice` callback reporting `"paid"` is just the browser saying so: show "thanks", grant on the server.
- `pre_checkout_query`: answer within 10 seconds; check `invoice_payload` points to this user's real order and `total_amount` and currency (`XTR` for Stars) match the server price.
- Prices go into `createInvoiceLink` / `sendInvoice` from the server, never from the Mini App request (S6).
- Save `telegram_payment_charge_id` under a unique constraint (S16): it stops double delivery and `refundStarPayment` needs it.

## S8 / S10
- Per-user limits on AI commands and anything that costs money; broadcasts to all users only from admins.
- Documents users send (passport photos are common in bots) go to private storage, deleted when no longer needed (💡 collect less).

## Owner checklist
Token only in server env (rotated if it was ever shared); webhook set with `secret_token`; admin ids in env, not in code.
