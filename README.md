# FinApp API

The backend for **[FinApp](https://github.com/prasanth-p8/finapp-mobile)**, a
UPI-style mobile banking demo app. It handles sign-up and login, MPIN and
fingerprint login, demo payments, transaction history and security changes
confirmed by email OTP.

**Live API:** https://finapp-api-w49m.onrender.com (health check:
[`/health`](https://finapp-api-w49m.onrender.com/health))
&nbsp;·&nbsp;
**Android app:** [Download FinApp.apk](https://github.com/prasanth-p8/finapp-mobile/releases/latest/download/FinApp.apk)

> **Demo only.** Balances and payments are demo money stored in MongoDB. No
> real bank, card network or UPI system is connected.

---

## Features

### Accounts and login
- Sign up with name, mobile number, email and password. Each new account gets
  a UPI ID, a savings account number, a virtual debit card and a **₹10,000**
  demo balance.
- Password login returns a short-lived session token (JWT, 12 hours).
- **MPIN login per phone**: the app sets a 6-digit MPIN once and gets a
  random device token. Later opens on that phone use device token + MPIN.
  Only a hash of the device token is stored. Up to 5 phones per account.
- **New phone check**: a password login on a new phone must confirm the
  existing MPIN, so the MPIN is never reset silently.
- **Fingerprint / face login** using a second device secret that the phone
  releases only after a biometric scan.
- **Forgot password** with an OTP sent by email (or SMS). Resetting the
  password signs out every phone.

### Payments
- Send demo money by **UPI ID**, approved with a **4-digit UPI PIN**
  (up to ₹1,00,000 per payment).
- Look up a receiver by **UPI ID or mobile number** (accepts `+91` / `0`
  prefixes) before paying.
- **3 wrong UPI PINs lock it for 15 minutes**; the lock time is returned so
  the app can show it.
- Failed payments are recorded too, with the reason.
- **Transaction history** with Sent / Received filter, search and paging.
- **Recent contacts**: the last people you paid or got money from.
- **Profile photos**: users can upload a photo; others' photos are served as
  cacheable images for the app's lists.

### Security
- **Change password, reset UPI PIN and reset MPIN** each need the current
  password **and an email OTP** sent for that specific change.
- **Deactivate account** (with email OTP): all data is kept, but every login
  and request is refused with a "visit the nearest branch" message.
- OTPs are 6 digits, valid for 10 minutes, limited to 5 wrong tries and one
  resend per minute, and stored only as hashes.
- Passwords, PINs, MPINs and OTPs are hashed with bcrypt.
- Wrong MPINs: 5 in a row un-register all phones.
- Rate limits per IP: password login allows 10 failed tries per 15 minutes
  (successful logins don't count); MPIN, fingerprint, OTP and recovery routes
  have their own stricter limits.
- `helmet` security headers, request validation with `zod`, and a 400 KB
  body limit.
- Errors return `{ message, code }` (for example `WRONG_MPIN`,
  `ACCOUNT_DEACTIVATED`, `INVALID_OTP`) so the app can react to them.

## Tech stack

| Area | Used |
|---|---|
| Runtime | Node.js 20+, Express 5 |
| Database | MongoDB (Atlas) with Mongoose |
| Auth | JSON Web Tokens, bcryptjs |
| Validation | zod |
| Security | helmet, express-rate-limit, cors |
| Email OTP | [Brevo](https://www.brevo.com/) transactional email (free plan) |
| SMS OTP (optional) | MSG91, Twilio or Fast2SMS |
| Hosting | [Render](https://render.com/) web service |

## API routes

`[auth]` = needs `Authorization: Bearer <token>`.
`[limited]` = stricter rate limit.

### `/auth`
| Method | Path | Purpose |
|---|---|---|
| POST | `/register` | Create an account |
| POST | `/login` `[limited]` | Password login |
| GET | `/me` `[auth]` | Current user |
| POST | `/set-pin` `[auth]` | Set the first UPI PIN |
| POST | `/mpin` `[auth]` | Set an MPIN and register this phone |
| POST | `/mpin/verify` `[auth]` `[limited]` | Confirm the existing MPIN on a new phone |
| POST | `/mpin-login` `[limited]` | Log in with device token + MPIN |
| POST | `/biometric/enable` `[auth]` | Turn on fingerprint login for this phone |
| POST | `/biometric/disable` `[auth]` | Turn it off |
| POST | `/biometric-login` `[limited]` | Log in with the fingerprint secret |
| POST | `/device/forget` | Un-register this phone |
| POST | `/forgot-password` `[limited]` | Email a password-reset OTP |
| POST | `/reset-password` `[limited]` | Reset the password with the OTP |
| POST | `/reset-pin` `[limited]` | Reset the UPI PIN with phone + password |
| POST | `/security-otp` `[auth]` `[limited]` | Email an OTP for a password / PIN / MPIN change or deactivation |
| POST | `/change-password` `[auth]` `[limited]` | Change password (password + OTP) |
| POST | `/change-pin` `[auth]` `[limited]` | Reset UPI PIN (password + OTP) |
| POST | `/change-mpin` `[auth]` `[limited]` | Reset MPIN (password + OTP) |

### `/users` (all `[auth]`)
| Method | Path | Purpose |
|---|---|---|
| GET | `/wallet` | Balance, UPI ID and account number |
| GET | `/account` | Account, debit card, photo and UPI PIN lock status |
| PUT | `/avatar` | Upload a profile photo (JPEG / PNG / WebP) |
| DELETE | `/avatar` | Remove the profile photo |
| GET | `/avatar/:userId` | Another user's photo as an image |
| GET | `/lookup?upi=` or `?phone=` | Find a receiver before paying |
| POST | `/deactivate` | Deactivate the account (password + OTP) |

### `/transactions` (all `[auth]`)
| Method | Path | Purpose |
|---|---|---|
| POST | `/send` | Pay a UPI ID with the UPI PIN |
| GET | `/?type=&search=&page=&limit=` | Transaction history |
| GET | `/recent-contacts` | Recently paid / received people |
| GET | `/:txnId` | One transaction |

### Other
| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| GET | `/support` | Support contacts and safety tips |

## Run locally

1. Install dependencies:

   ```bash
   npm install
   ```

2. Create a `.env` file (never commit it; it's in `.gitignore`):

   ```bash
   MONGO_URI=mongodb+srv://<user>:<password>@<cluster>/<db>
   JWT_SECRET=<a long random string>
   PORT=5000

   # OTP delivery: email via Brevo
   OTP_CHANNEL=email
   EMAIL_PROVIDER=brevo        # or "console" to print OTPs in the terminal
   BREVO_API_KEY=<your Brevo API key>
   EMAIL_FROM=<a sender email verified in Brevo>
   EMAIL_FROM_NAME=FinApp
   SMS_PROVIDER=console

   # Local testing only (leave unset on a server)
   SHOW_DEV_OTP=true           # also returns the OTP in the API response
   SIMULATE_FAILURES=true      # makes about 1 in 10 payments fail
   ```

3. Start the server with auto-reload:

   ```bash
   npm run dev
   ```

   The API runs at `http://localhost:5000`. To use it from a phone on the
   same Wi-Fi, set the mobile app's `EXPO_PUBLIC_API_URL` to
   `http://<your-computer-ip>:5000`.

### Environment variables

| Variable | Required | Notes |
|---|---|---|
| `MONGO_URI` | Yes | MongoDB connection string (Atlas for hosting) |
| `JWT_SECRET` | Yes | Secret for signing session tokens |
| `PORT` | No | Defaults to 5000; Render sets it automatically |
| `OTP_CHANNEL` | No | `email` (default) or `sms` |
| `EMAIL_PROVIDER` | No | `brevo` or `console` (default, logs only) |
| `BREVO_API_KEY`, `EMAIL_FROM`, `EMAIL_FROM_NAME` | For email OTP | Use a Brevo key limited to sending transactional email |
| `SMS_PROVIDER` | No | `msg91`, `twilio`, `fast2sms` or `console` (default) |
| `SMS_COUNTRY_CODE`, `MSG91_AUTH_KEY`, `MSG91_TEMPLATE_ID`, `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM`, `FAST2SMS_API_KEY` | For SMS OTP | Only for the chosen SMS provider |
| `BANK_IFSC`, `BANK_BRANCH` | No | Shown in account details |
| `SUPPORT_WHATSAPP`, `SUPPORT_PHONE`, `SUPPORT_EMAIL`, `SUPPORT_ADDRESS` | No | Shown on the support screen |
| `SHOW_DEV_OTP` | Local only | Never set on a public server |
| `SIMULATE_FAILURES` | Local only | Random payment failures for testing |

## Deploy on Render

1. Create a **Web Service** from this repo: runtime **Node**, branch `main`,
   build command `npm install`, start command `npm start`.
2. Add the environment variables above (not `PORT`, `SHOW_DEV_OTP` or
   `SIMULATE_FAILURES`).
3. In MongoDB Atlas **Network Access**, allow `0.0.0.0/0`, because Render's
   free plan has no fixed IP address.
4. Every push to `main` redeploys automatically.

On the free plan the service sleeps after 15 minutes without requests; the
next request can take up to a minute while it wakes up.

## Project structure

```
src/
  server.js       Starts the server and connects to MongoDB
  app.js          Express app, security middleware and routes
  config/         Database connection
  routes/         auth, users, transactions, support
  models/         User, Transaction
  middleware/     Login check (JWT + account status), error handler
  services/       OTP delivery by email (Brevo) or SMS
  utils/          Account numbers, account status, photo links, security OTP
```
