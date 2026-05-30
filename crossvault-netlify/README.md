# CrossVault — Netlify (Functions + Blobs)

A cross-game trade-ad board with real server-side accounts, private messaging,
trade verification, and moderation. Everything is stored in **Netlify Blobs**
(no external database, no API keys) and all trust-sensitive logic runs in a
**Netlify Function**, so it persists across redeploys and is shared by every
visitor.

```
crossvault-netlify/
├── netlify.toml                 # publish dir + /api routing
├── package.json                 # @netlify/blobs dependency
├── public/
│   └── index.html               # the front-end (calls /api)
└── netlify/functions/
    └── api.mjs                  # the whole backend (one function)
```

## Important: this needs Functions, so don't drag-and-drop the HTML

Dragging a single file (or a plain folder) into the Netlify drop zone deploys
*static files only* — it won't install dependencies or run the function, which
is exactly why data wasn't saving before. Use one of these instead.

### Option A — Deploy from Git (recommended)
1. Put this folder in a Git repo (GitHub/GitLab/Bitbucket) and push.
2. In Netlify: **Add new site → Import an existing project**, pick the repo.
3. Build settings: **Build command:** *(leave blank)* · **Publish directory:** `public`
   (these are already set in `netlify.toml`).
4. Deploy. Netlify installs `@netlify/blobs` and bundles the function automatically.

### Option B — Netlify CLI
```bash
npm install -g netlify-cli
cd crossvault-netlify
npm install
netlify deploy --build --prod
```

### Local development
```bash
npm install
netlify dev          # serves the site + functions + a local Blobs sandbox at http://localhost:8888
```

## Netlify Blobs

Blobs works automatically inside Netlify Functions — no environment variables,
tokens, or setup. Data is written to these stores: `users`, `ads`, `trades`,
`vouches`, `messages`, `sessions`, `meta`.

On first request the app seeds demo data **once** (guarded by a `seeded` flag in
the `meta` store). Redeploys do **not** reseed or wipe anything. To start fresh,
delete the site's blob stores from the Netlify dashboard (**Site → Blobs**) or
with the CLI, then reload.

## Sign in with Google (optional)

The login screen shows a "Sign in with Google" button. It's off until you give
the server a Google OAuth Client ID — until then a helpful placeholder explains
the setup. To enable it:

1. In **Google Cloud Console → APIs & Services → Credentials**, create an
   **OAuth 2.0 Client ID** (Application type: *Web application*).
2. Under **Authorized JavaScript origins**, add your site origins, e.g.
   `https://your-site.netlify.app` and (for local dev) `http://localhost:8888`.
3. In **Netlify → Site settings → Environment variables**, add
   `GOOGLE_CLIENT_ID` = the Client ID from step 1.
4. Redeploy. The real Google button appears automatically.

How it works: the browser receives a signed ID token from Google; the server
verifies that token (signature, audience, issuer, expiry) with
`google-auth-library` before creating a session — the client is never trusted to
say who it is. No client secret is needed or stored. A first-time Google user
gets an auto-generated username; returning users are matched by their Google
account ID. Google sign-in does **not** grant the trader ✔ badge (that still
comes only from a moderator approving real trade evidence).

## Demo accounts (all password `demo`)
- Traders: `voidtrader`, `slicemaster`, `arc_fn`, `octane_o7`, `pinewood`, `fadeking`
- **Moderator:** `pokelon` — gets the 🛡 Mod queue to approve/reject trade evidence

## What's enforced on the server
- Passwords are salted + hashed (scrypt); only public fields are ever sent to the browser.
- Sessions are random tokens in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie.
- Rep is granted **only** when a moderator approves evidence — never by the client.
- Moderator actions check a server-side `mod` role (not a username string).
- You can only delete/complete your own listings.
- Link and slur filtering run again on the server for every message (the browser
  filter is just instant feedback).

## Still worth hardening before real use
This is a solid prototype, but for production you'd still add: rate limiting on
auth + posting + messaging, an upload size cap and/or virus scan on evidence
images, pagination (the current code lists all blobs per request — fine for a
demo, not for scale), email verification / password reset, an audit log for
moderator actions, and CSRF protection if you ever switch cookies to `SameSite=None`.
