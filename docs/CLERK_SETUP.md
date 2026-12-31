# Clerk Setup Guide (Vite + React 19 + Express Hybrid SSO)

BlastRadius KYC supports optional **Google OAuth and Email authentication via Clerk** (`@clerk/clerk-react` v5 Core 2 + `@clerk/backend` v3) while preserving full backward compatibility with Argon2id Admin Portal logins, Email OTP logins, DigiLocker PKCE, and Banking IFSC verification.

## How the Hybrid Integration Works

1. **Runtime Discovery (`GET /api/auth/config`)**:
   - [RootBootstrap.jsx](../client/src/components/RootBootstrap.jsx) checks `VITE_CLERK_PUBLISHABLE_KEY` at build time and also polls `/api/auth/config` at runtime, wrapping the app in `<ClerkProvider>` automatically when `CLERK_PUBLISHABLE_KEY` and `CLERK_SECRET_KEY` are configured on the server.
2. **Hosted Google / Email Flow ([ClerkAuthBox.jsx](../client/src/components/ClerkAuthBox.jsx))**:
   - Renders `Google / Email Sign In` (`<SignInButton mode="modal">`) and `Clerk Signup` (`<SignUpButton mode="modal">`) inside the Customer Portal card only.
3. **Zero-Trust Token Exchange (`POST /api/auth/clerk/exchange` in [routes/auth.js](../routes/auth.js))**:
   - Verifies the Clerk session JWT cryptographically via `@clerk/backend` (`verifyToken` + `createClerkClient`), creates or loads a strict `role: 'user'` customer in Neon Postgres or MongoDB, updates Redis live presence (`presenceStore`), and issues BlastRadius's internal 1-hour `HS256` `jti`-backed JWT.
   - **Privileged Admin Isolation:** Existing `admin` emails are blocked from customer SSO exchange (`403`), keeping the Restricted Admin Portal strictly isolated behind Argon2id password + RFC-6238 TOTP 2FA.
4. **Dynamic Content-Security-Policy ([app.js](../app.js))**:
   - When Clerk keys are present, `uiCsp` automatically permits official Clerk & Google OAuth origins (`*.clerk.accounts.dev`, `*.clerk.com`, `img.clerk.com`, `challenges.cloudflare.com`, `accounts.google.com`) while keeping strict `'self'` CSP when Clerk is disabled.

---

## Linking Your Existing Clerk Application (`app_3OEBFNSk8DCOTBsWGGYvV2KjTkQ`)

Because Clerk Core 2 SDKs are already integrated in this repository, **skip `clerk init`** and link the selected application directly from your host terminal:

```bash
# 1. Authenticate Clerk CLI in your local browser
npx -y clerk@latest auth login

# 2. Link the Dashboard-selected application
npx -y clerk@latest link --app app_3OEBFNSk8DCOTBsWGGYvV2KjTkQ

# 3. Pull development keys into your local .env (do not commit .env)
npx -y clerk@latest env pull
```

> **Framework Note:** This repo uses **Vite + React 19** (`client/`) and **Express 4** (root & `microservices/gateway`), not Next.js. In Vite, Clerk uses `@clerk/clerk-react` (`<SignedIn>` / `<SignedOut>` / `ClerkProvider`) and `VITE_CLERK_PUBLISHABLE_KEY` / `CLERK_PUBLISHABLE_KEY` + `CLERK_SECRET_KEY`.

## Cloud Deployment Variables (Render & Vercel)

Set these keys in your Render Web Service or Vercel Project Environment Variables:

- `CLERK_PUBLISHABLE_KEY=pk_...` *(and optionally `VITE_CLERK_PUBLISHABLE_KEY=pk_...`)*
- `CLERK_SECRET_KEY=sk_...`

In your Clerk Dashboard → **User & Authentication**, enable **Google** and **Email address** so customers immediately see Google + Email verification options inside the BlastRadius Customer Portal.
