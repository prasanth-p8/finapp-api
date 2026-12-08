// Email OTP for sensitive account changes (Profile > Security, deactivate).
// The OTP is sent by POST /auth/security-otp; the change routes check it here.
const bcrypt = require("bcryptjs");
const httpError = require("./httpError");

const OTP_MAX_ATTEMPTS = 5;

// What each OTP is for; finishes "Use this OTP to ..." in the email
const SECURITY_PURPOSES = {
  password: "change your password",
  pin: "change your UPI PIN",
  mpin: "change your login MPIN",
  deactivate: "deactivate your account",
};

// Checks the OTP for `purpose`. Wrong codes count towards a limit; on
// success the OTP is cleared (saved together with the change).
async function checkSecurityOtp(user, otp, purpose) {
  const invalid = httpError(400, "Invalid or expired OTP", "INVALID_OTP");
  if (
    !user.securityOtpHash ||
    user.securityOtpPurpose !== purpose ||
    !user.securityOtpExpires ||
    user.securityOtpExpires < new Date()
  ) {
    throw invalid;
  }
  if (user.securityOtpAttempts >= OTP_MAX_ATTEMPTS) {
    throw httpError(429, "Too many wrong OTPs. Request a new one.");
  }
  if (!(await bcrypt.compare(otp, user.securityOtpHash))) {
    user.securityOtpAttempts += 1;
    await user.save();
    throw invalid;
  }
  user.securityOtpHash = null;
  user.securityOtpPurpose = null;
  user.securityOtpExpires = null;
  user.securityOtpAttempts = 0;
}

module.exports = { SECURITY_PURPOSES, checkSecurityOtp };
