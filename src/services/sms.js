// sms.js — sends OTP text messages through the provider set in SMS_PROVIDER.
// Supported: "twilio", "msg91", "fast2sms", "console" (default: just logs, for local dev).
const httpError = require("../utils/httpError");

const COUNTRY_CODE = () => process.env.SMS_COUNTRY_CODE || "91";

const otpText = (otp) =>
  `${otp} is your FinApp OTP to reset your password. It is valid for 10 minutes. Do not share it with anyone.`;

async function ensureOk(res, provider) {
  if (res.ok) return;
  const body = await res.text().catch(() => "");
  console.error(`[sms:${provider}] ${res.status} ${body}`);
  throw httpError(502, "Could not send OTP. Please try again.");
}

const providers = {
  // https://www.twilio.com/docs/messaging/api/message-resource#create-a-message-resource
  async twilio(phone, otp) {
    const sid = process.env.TWILIO_ACCOUNT_SID;
    const token = process.env.TWILIO_AUTH_TOKEN;
    const res = await fetch(
      `https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`,
      {
        method: "POST",
        headers: {
          Authorization: `Basic ${Buffer.from(`${sid}:${token}`).toString("base64")}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          To: `+${COUNTRY_CODE()}${phone}`,
          From: process.env.TWILIO_FROM,
          Body: otpText(otp),
        }),
      },
    );
    await ensureOk(res, "twilio");
  },

  // https://docs.msg91.com/otp/sendotp — template must contain ##OTP##.
  // We pass our own OTP and verify it ourselves, so MSG91's Verify OTP isn't used.
  async msg91(phone, otp) {
    const params = new URLSearchParams({
      template_id: process.env.MSG91_TEMPLATE_ID,
      mobile: `${COUNTRY_CODE()}${phone}`,
      otp,
      otp_length: String(otp.length),
      otp_expiry: "10",
      realTimeResponse: "1",
    });
    const res = await fetch(`https://control.msg91.com/api/v5/otp?${params}`, {
      method: "POST",
      headers: {
        authkey: process.env.MSG91_AUTH_KEY,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    await ensureOk(res, "msg91");
    // MSG91 answers 200 even for errors (bad template, no number), so check the body
    const data = await res.json().catch(() => ({}));
    if (data.type !== "success") {
      console.error(`[sms:msg91] ${JSON.stringify(data)}`);
      throw httpError(502, "Could not send OTP. Please try again.");
    }
  },

  // Fast2SMS OTP route (India only) — sends "Your OTP is <otp>"
  async fast2sms(phone, otp) {
    const res = await fetch("https://www.fast2sms.com/dev/bulkV2", {
      method: "POST",
      headers: {
        authorization: process.env.FAST2SMS_API_KEY,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        route: "otp",
        variables_values: otp,
        numbers: phone,
      }),
    });
    await ensureOk(res, "fast2sms");
  },

  async console(phone, otp) {
    console.log(`[sms:console] OTP for ${phone}: ${otp}`);
  },
};

exports.sendOtpSms = async (phone, otp) => {
  const name = process.env.SMS_PROVIDER || "console";
  const send = providers[name];
  if (!send) throw new Error(`Unknown SMS_PROVIDER "${name}"`);
  await send(phone, otp);
};
