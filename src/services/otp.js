// otp.js — picks how an OTP reaches the user.
// OTP_CHANNEL=email (default, free) sends to the account's email;
// OTP_CHANNEL=sms uses the SMS provider. Accounts without an email fall back to SMS.
// `purpose` finishes the sentence "Use this OTP to ..." in the email.
// Returns a masked address, e.g. "pr****@gmail.com", for the app to show.
const { sendOtpEmail } = require("./email");
const { sendOtpSms } = require("./sms");

const maskEmail = (email) => {
  const [name, domain] = email.split("@");
  return `${name.slice(0, 2)}${"*".repeat(Math.max(name.length - 2, 2))}@${domain}`;
};

exports.deliverOtp = async (user, otp, purpose = "reset your password") => {
  const channel = process.env.OTP_CHANNEL || "email";
  if (channel === "email" && user.email) {
    await sendOtpEmail(user.email, user.name, otp, purpose);
    return maskEmail(user.email);
  }
  await sendOtpSms(user.phone, otp);
  return `XXXXXX${user.phone.slice(-4)}`;
};
