# Phoenix Codex — Backend API

The REST API behind the **Phoenix Codex** storefront ([codex](https://github.com/thet-ERROR/Codex),
live at https://codex-iota-nine.vercel.app): accounts, the catalogue of PCs, orders, the community
vote, reviews, the daily wheel, the RAM RUSH leaderboard and the admin panel's functions.

> **Status: pre-launch.** Everything below works end to end and is tested, but the shop is not open.
> While `ORDERS_LIVE` is not `true`, orders are marked **DEMO**, numbered `DEMO-0001…`, and the site
> says no real order is placed. On the day real orders start, set it to `true` (they become `PX-0001…`).

## What it does
- **Accounts** — sign-up with email verification (60 s resend cooldown, a "wasn't me" link that locks
  the account for five days), login, password reset, profile with XP, ranks, achievements and rewards.
- **Catalogue (drops)** — PCs with specs, prices, stock, strong points, an optional note per part.
- **Orders** — guests or members place a reservation-style order; the customer gets an email with a
  private link to their order page (cancel until packed, return inside the return window, problem
  report within the two-year guarantee). The admin moves it through its steps; box codes are issued
  for reviews and the order closes itself once the return window has passed.
- **Reviews** — only with a code from the box (valid for two weeks after delivery); no automatic 5★.
- **Vote** — the community votes on the next build; when it unlocks it becomes a normal Live Drop.
- **Daily wheel** — coupons and bonus spins; the server decides every result.
- **Themes** — which looks an account has won (free, wheel, rank, secret), computed from what is stored.
- **RAM RUSH** — the mini game's leaderboard: a ticket per run, plausibility checks on every score,
  a top 10 per level. Only verified accounts are ranked.
- **Newsletter**, **site status / maintenance mode** and the **admin panel** API (PCs, orders, reviews,
  users, settings), protected by a password and **two-factor sign-in** (TOTP, with recovery codes).

## 🛡️ Security
- **CORS** — an explicit allowlist (`FRONTEND_URL`, with one narrow wildcard for Vercel previews); no
  `*` fallback, so a missing variable fails closed.
- **Rate limiting** — separate limits for public reads, general writes, login, orders, requests and
  game submissions, plus a per-account login lockout.
- **Passwords and sessions** — bcrypt through a bounded queue (so a burst of logins cannot starve the
  server); short-lived scoped JWTs for users and admin, revocable with `tokenVersion`.
- **Admin** — password + TOTP; the TOTP secret is stored encrypted (AES-256-GCM, key in `ADMIN_2FA_KEY`, never in the database); recovery codes are shown once.
- **Orders** — the private order link holds a random token that is stored only as a hash and compared
  in constant time.
- **Input** — every string from a request is type-checked before it is used (`src/lib/validation.js`).
- **Headers** — Helmet; secrets live only in environment variables (the repository is public).

## 🛠️ Tech stack
- **Node.js & Express 5** — routing.
- **MongoDB & Mongoose** — data, with in-memory read caches that every write clears.
- **bcrypt**, **jsonwebtoken**, **helmet**, **express-rate-limit**, **cors**, **dotenv**.
- **Mailjet Send API** — transactional email over HTTPS. Render's free tier blocks outbound SMTP
  (ports 25/465/587), so SMTP-based delivery cannot work from this host.
- Hosted on **Render**; the database is MongoDB.

## ⚙️ Installation & setup
1. Clone the repository.
2. Run `npm install`.
3. Copy `.env.example` to `.env` and fill it in. Every variable is documented there; `DB_URI`,
   `JWT_SECRET` and `ADMIN_PASSWORD` are required or the authenticated routes refuse to work.
   Use a development database, never the production one.
4. Start the server with `node server.js` (port 5000 unless `PORT` is set).

## 📁 Project structure
`server.js` is the entry point: it wires the pieces below together in the order a request meets them
(headers, CORS, rate limits, maintenance check, routes, error handler).

- `src/config.js` — settings read from the environment.
- `src/security/` — CORS allowlist, rate limits, per-account login lockout, the bcrypt queue, admin
  two-factor, and the session gates (`auth`, `authUser`, `requireVerified`, …).
- `src/models/` — the Mongoose schemas, plus `cache.js`.
- `src/lib/` — shared logic: prices, orders and their lifecycle, emails, achievements and ranks,
  themes, the vote's clock and outcome, the wheel, RAM RUSH run checks, TOTP.
- `src/routes/` — one file per area (accounts, drops, orders, vote, reviews, wheel, ramrush, admin, …),
  each a router with the full `/api/...` paths.

## 🧪 Tests
`tests/` holds about 220 API tests that start the real `server.js` against a throw-away in-memory
MongoDB, with the Mailjet call captured so emailed links can be followed. Nothing leaves the machine,
and the harness refuses to start unless the database is local.

```
cd tests
npm install
npm test
```

Run them before every merge to `main`. They have their own `package.json`, so Render never installs them.

## 👷 Development workflow
Same Git Flow as the frontend: development and testing happen on `main-test`, merged into `main` via
pull request. Render auto-deploys from `main` only, so `main-test` is the safety net — a push there
never touches production.

## 🚢 Deploy order
The API and the storefront are separate repositories with independent deploys, and a single feature
often touches both. **Always deploy this repository first**, wait for Render to report *Live*, and only
then merge the frontend PR.

Backend changes are additive (a new route, a new field), so an older frontend keeps working against a
newer API. The reverse does not: a frontend that ships first calls routes that do not exist yet and
fails in production.

> Render's free instance spins down when idle, so the first request after a deploy can take 50+
> seconds. Wake it with one request before concluding a deploy is broken.

## License
GPL-3.0 — see [LICENSE](LICENSE).
