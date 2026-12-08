// email.js — sends OTP emails through the provider set in EMAIL_PROVIDER.
// Supported: "brevo" (free plan: 300 emails/day), "console" (default: just logs, for local dev).
const httpError = require("../utils/httpError");

// `purpose` is fixed text chosen by the server, e.g. "change your UPI PIN"
const subject = (purpose) => `Your FinApp OTP to ${purpose}`;

const text = (name, otp, purpose) =>
  `Hi ${name},\n\n${otp} is your FinApp OTP to ${purpose}. It is valid for 10 minutes.\n\nNever share this code with anyone — FinApp staff will never ask for it. If you didn't request this, you can ignore this email.\n\n— FinApp`;

// Names are user-entered, so escape them before putting them in HTML
const escapeHtml = (s) =>
  s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const html = (name, otp, purpose) => `
<div style="font-family:Arial,sans-serif;max-width:420px;margin:auto;padding:24px;color:#111827">
  <h2 style="color:#4f46e5;margin:0 0 16px">FinApp</h2>
  <p>Hi ${escapeHtml(name)},</p>
  <p>Use this OTP to ${purpose}. It is valid for <b>10 minutes</b>.</p>
  <p style="font-size:32px;font-weight:800;letter-spacing:8px;color:#4f46e5;margin:24px 0">${otp}</p>
  <p style="color:#6b7280;font-size:13px">Never share this code with anyone — FinApp staff will never ask for it.
  If you didn't request this, you can ignore this email.</p>
</div>`;

const providers = {
  // https://developers.brevo.com/reference/sendtransacemail
  async brevo(to, name, otp, purpose) {
    const res = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: {
        "api-key": process.env.BREVO_API_KEY,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        sender: {
          name: process.env.EMAIL_FROM_NAME || "FinApp",
          email: process.env.EMAIL_FROM, // must be a verified sender in Brevo
        },
        to: [{ email: to, name }],
        subject: subject(purpose),
        textContent: text(name, otp, purpose),
        htmlContent: html(name, otp, purpose),
      }),
    });
    if (!res.ok) {
      console.error(`[email:brevo] ${res.status} ${await res.text().catch(() => "")}`);
      throw httpError(502, "Could not send OTP. Please try again.");
    }
  },

  async console(to, name, otp, purpose) {
    console.log(`[email:console] OTP to ${purpose} for ${to}: ${otp}`);
  },
};

exports.sendOtpEmail = async (
  to,
  name,
  otp,
  purpose = "reset your password",
) => {
  const provider = process.env.EMAIL_PROVIDER || "console";
  const send = providers[provider];
  if (!send) throw new Error(`Unknown EMAIL_PROVIDER "${provider}"`);
  await send(to, name, otp, purpose);
};
