// otp.js — picks how a password-reset OTP reaches the user.
// OTP_CHANNEL=email (default, free) sends to the account's email;
// OTP_CHANNEL=sms uses the SMS provider. Accounts without an email fall back to SMS.
const { sendOtpEmail } = require("./email");
const { sendOtpSms } = require("./sms");

exports.deliverOtp = async (user, otp) => {
  const channel = process.env.OTP_CHANNEL || "email";
  if (channel === "email" && user.email) {
    await sendOtpEmail(user.email, user.name, otp);
  } else {
    await sendOtpSms(user.phone, otp);
  }
};
