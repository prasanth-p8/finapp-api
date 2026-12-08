const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const rateLimit = require("express-rate-limit");
const { z } = require("zod");

const User = require("../models/User");
const auth = require("../middleware/auth");
const httpError = require("../utils/httpError");
const { deliverOtp } = require("../services/otp");
const {
  newAccountNumber,
  newDebitCard,
  ensureAccount,
} = require("../utils/account");
const asyncHandler = require("../utils/asyncHandler");
const { assertActive } = require("../utils/accountStatus");
const {
  SECURITY_PURPOSES,
  checkSecurityOtp,
} = require("../utils/securityOtp");

const router = express.Router();

const registerSchema = z.object({
  name: z.string().trim().min(2, "Name is too short"),
  phone: z.string().regex(/^\d{10}$/, "Phone must be 10 digits"),
  email: z.string().trim().toLowerCase().email("Enter a valid email"),
  password: z.string().min(6, "Password must be at least 6 characters"),
});

const loginSchema = z.object({
  phone: z.string().regex(/^\d{10}$/, "Phone must be 10 digits"),
  password: z.string().min(1, "Password is required"),
});

const pinSchema = z.object({
  pin: z.string().regex(/^\d{4}$/, "PIN must be 4 digits"),
});

const forgotSchema = z.object({
  phone: z.string().regex(/^\d{10}$/, "Phone must be 10 digits"),
});

const resetPasswordSchema = z.object({
  phone: z.string().regex(/^\d{10}$/, "Phone must be 10 digits"),
  otp: z.string().regex(/^\d{6}$/, "OTP must be 6 digits"),
  password: z.string().min(6, "Password must be at least 6 characters"),
});

const resetPinSchema = z.object({
  phone: z.string().regex(/^\d{10}$/, "Phone must be 10 digits"),
  password: z.string().min(1, "Password is required"),
  pin: z.string().regex(/^\d{4}$/, "PIN must be 4 digits"),
});

// Profile > Security: each change needs the current password and an OTP
// sent to the registered email (via /security-otp)
const otpField = z
  .string({ error: "Enter the 6-digit OTP" })
  .regex(/^\d{6}$/, "Enter the 6-digit OTP");

const securityOtpSchema = z.object({
  purpose: z.enum(["password", "pin", "mpin", "deactivate"]),
  password: z.string().min(1, "Enter your password"),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1, "Enter your current password"),
  newPassword: z.string().min(6, "Password must be at least 6 characters"),
  otp: otpField,
});

const changePinSchema = z.object({
  password: z.string().min(1, "Enter your password"),
  pin: z.string().regex(/^\d{4}$/, "PIN must be 4 digits"),
  otp: otpField,
});

const changeMpinSchema = z.object({
  password: z.string().min(1, "Enter your password"),
  mpin: z.string().regex(/^\d{6}$/, "MPIN must be 6 digits"),
  otp: otpField,
});

const OTP_TTL_MS = 10 * 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;
const OTP_RESEND_MS = 60 * 1000;

// Stricter limit for endpoints that can be used to guess OTPs/passwords
const recoveryLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: "Too many attempts. Please try again later." },
});

// Password login: 10 failed tries per IP every 15 minutes. Successful
// logins don't count, so people sharing a network aren't blocked.
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: "Too many login attempts. Please try again in 15 minutes." },
});

// Short-lived session token. The app keeps it in memory only; on the next
// launch the user unlocks with their MPIN to get a fresh one.
const signToken = (userId) =>
  jwt.sign({ sub: userId }, process.env.JWT_SECRET, { expiresIn: "12h" });

const mpinSchema = z.object({
  mpin: z.string().regex(/^\d{6}$/, "MPIN must be 6 digits"),
});

const mpinLoginSchema = z.object({
  deviceToken: z.string().min(20).max(200),
  mpin: z.string().regex(/^\d{6}$/, "MPIN must be 6 digits"),
});

const deviceSchema = z.object({
  deviceToken: z.string().min(20).max(200),
});

const biometricLoginSchema = z.object({
  deviceToken: z.string().min(20).max(200),
  bioToken: z.string().min(20).max(200),
});

const MPIN_MAX_ATTEMPTS = 5;
const MAX_DEVICES = 5;

const hashDeviceToken = (token) =>
  crypto.createHash("sha256").update(token).digest("hex");

// Brute-force guard for MPIN unlock (on top of the per-account attempt limit)
const mpinLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: "Too many attempts. Please try again later." },
});

async function generateUpiId(name) {
  const base = name.toLowerCase().replace(/[^a-z]/g, "") || "user";
  let candidate = `${base}@finapp`;
  while (await User.exists({ upiId: candidate })) {
    candidate = `${base}${Math.floor(100 + Math.random() * 900)}@finapp`;
  }
  return candidate;
}

router.post(
  "/register",
  asyncHandler(async (req, res) => {
    const { name, phone, email, password } = registerSchema.parse(req.body);

    if (await User.exists({ phone })) {
      throw httpError(409, "Phone number already registered");
    }
    if (await User.exists({ email })) {
      throw httpError(409, "Email already registered");
    }

    const user = await User.create({
      name,
      phone,
      email,
      passwordHash: await bcrypt.hash(password, 10),
      upiId: await generateUpiId(name),
      accountNumber: await newAccountNumber(),
      debitCard: await newDebitCard(),
    });

    res.status(201).json({ token: signToken(user.id), user: user.toPublic() });
  }),
);

router.post(
  "/login",
  loginLimiter,
  asyncHandler(async (req, res) => {
    const { phone, password } = loginSchema.parse(req.body);

    const user = await User.findOne({ phone });
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      throw httpError(401, "Invalid phone or password");
    }
    assertActive(user); // only revealed after a correct password

    await ensureAccount(user);
    res.json({ token: signToken(user.id), user: user.toPublic() });
  }),
);

router.get(
  "/me",
  auth,
  asyncHandler(async (req, res) => {
    const user = await User.findById(req.userId);
    if (!user) throw httpError(404, "User not found");
    await ensureAccount(user);
    res.json({ user: user.toPublic() });
  }),
);

router.post(
  "/set-pin",
  auth,
  asyncHandler(async (req, res) => {
    const { pin } = pinSchema.parse(req.body);
    const user = await User.findById(req.userId);
    if (!user) throw httpError(404, "User not found");
    // Only for the first PIN; changing it goes through /change-pin
    if (user.pinHash) {
      throw httpError(409, "UPI PIN is already set. Change it from Profile.");
    }

    user.pinHash = await bcrypt.hash(pin, 10);
    user.pinAttempts = 0;
    user.pinLockedUntil = null;
    await user.save();

    res.json({ message: "PIN set", user: user.toPublic() });
  }),
);

// Register this device: after a password login (or sign-up) the app sets a
// 6-digit login MPIN. We return a random device token the app stores in
// secure storage; later launches unlock with deviceToken + MPIN.
router.post(
  "/mpin",
  auth,
  asyncHandler(async (req, res) => {
    const { mpin } = mpinSchema.parse(req.body);
    const user = await User.findById(req.userId);
    if (!user) throw httpError(404, "User not found");

    const deviceToken = crypto.randomBytes(32).toString("base64url");
    user.mpinHash = await bcrypt.hash(mpin, 10);
    user.mpinAttempts = 0;
    user.devices.push({ tokenHash: hashDeviceToken(deviceToken) });
    // Keep only the most recent devices
    if (user.devices.length > MAX_DEVICES) {
      user.devices = user.devices.slice(-MAX_DEVICES);
    }
    await user.save();

    res.json({ deviceToken, user: user.toPublic() });
  }),
);

// After a password login on a new phone, when the account already has an
// MPIN: confirm the existing MPIN (instead of setting a new one) and
// register this phone. Too many wrong tries clears the MPIN, so the user
// sets a new one (they have just proved who they are with the password).
router.post(
  "/mpin/verify",
  mpinLimiter,
  auth,
  asyncHandler(async (req, res) => {
    const { mpin } = mpinSchema.parse(req.body);
    const user = await User.findById(req.userId);
    if (!user) throw httpError(404, "User not found");
    if (!user.mpinHash) {
      throw httpError(400, "No MPIN set yet. Please create one.", "NO_MPIN");
    }

    if (!(await bcrypt.compare(mpin, user.mpinHash))) {
      user.mpinAttempts += 1;
      if (user.mpinAttempts >= MPIN_MAX_ATTEMPTS) {
        user.mpinHash = null;
        user.mpinAttempts = 0;
        user.devices = [];
        await user.save();
        throw httpError(
          401,
          "Too many wrong MPIN attempts. Please set a new MPIN.",
          "MPIN_RESET",
        );
      }
      await user.save();
      const left = MPIN_MAX_ATTEMPTS - user.mpinAttempts;
      throw httpError(
        401,
        `Wrong MPIN. ${left} attempt${left === 1 ? "" : "s"} left.`,
        "WRONG_MPIN",
      );
    }

    const deviceToken = crypto.randomBytes(32).toString("base64url");
    user.mpinAttempts = 0;
    user.devices.push({ tokenHash: hashDeviceToken(deviceToken) });
    if (user.devices.length > MAX_DEVICES) {
      user.devices = user.devices.slice(-MAX_DEVICES);
    }
    await user.save();

    res.json({ deviceToken, user: user.toPublic() });
  }),
);

// Quick login on a registered device with the MPIN
router.post(
  "/mpin-login",
  mpinLimiter,
  asyncHandler(async (req, res) => {
    const { deviceToken, mpin } = mpinLoginSchema.parse(req.body);
    const tokenHash = hashDeviceToken(deviceToken);

    const user = await User.findOne({ "devices.tokenHash": tokenHash });
    if (!user || !user.mpinHash) {
      throw httpError(
        401,
        "This device is not registered. Please log in with your password.",
        "DEVICE_NOT_REGISTERED",
      );
    }
    assertActive(user);

    if (!(await bcrypt.compare(mpin, user.mpinHash))) {
      user.mpinAttempts += 1;
      if (user.mpinAttempts >= MPIN_MAX_ATTEMPTS) {
        // Too many wrong MPINs: un-register all devices
        user.devices = [];
        user.mpinAttempts = 0;
        await user.save();
        throw httpError(
          401,
          "Too many wrong MPIN attempts. Please log in with your password and set a new MPIN.",
          "DEVICE_NOT_REGISTERED",
        );
      }
      await user.save();
      const left = MPIN_MAX_ATTEMPTS - user.mpinAttempts;
      throw httpError(
        401,
        `Wrong MPIN. ${left} attempt${left === 1 ? "" : "s"} left.`,
        "WRONG_MPIN",
      );
    }

    user.mpinAttempts = 0;
    const device = user.devices.find((d) => d.tokenHash === tokenHash);
    if (device) device.lastUsedAt = new Date();
    await ensureAccount(user);
    await user.save();

    res.json({ token: signToken(user.id), user: user.toPublic() });
  }),
);

// Turn on fingerprint/face login for this device. Returns a second random
// secret; the app stores it so it can only be read after a biometric scan.
router.post(
  "/biometric/enable",
  auth,
  asyncHandler(async (req, res) => {
    const { deviceToken } = deviceSchema.parse(req.body);
    const user = await User.findById(req.userId);
    if (!user) throw httpError(404, "User not found");

    const device = user.devices.find(
      (d) => d.tokenHash === hashDeviceToken(deviceToken),
    );
    if (!device) {
      throw httpError(
        400,
        "This device is not registered for this account.",
        "DEVICE_NOT_REGISTERED",
      );
    }

    const bioToken = crypto.randomBytes(32).toString("base64url");
    device.bioTokenHash = hashDeviceToken(bioToken);
    await user.save();
    res.json({ bioToken });
  }),
);

router.post(
  "/biometric/disable",
  auth,
  asyncHandler(async (req, res) => {
    const { deviceToken } = deviceSchema.parse(req.body);
    await User.updateOne(
      { _id: req.userId, "devices.tokenHash": hashDeviceToken(deviceToken) },
      { $set: { "devices.$.bioTokenHash": null } },
    );
    res.json({ message: "Fingerprint login turned off" });
  }),
);

// Log in with fingerprint/face: the app could only read bioToken after the
// phone's biometric check passed
router.post(
  "/biometric-login",
  mpinLimiter,
  asyncHandler(async (req, res) => {
    const { deviceToken, bioToken } = biometricLoginSchema.parse(req.body);
    const tokenHash = hashDeviceToken(deviceToken);

    const user = await User.findOne({ "devices.tokenHash": tokenHash });
    const device = user?.devices.find((d) => d.tokenHash === tokenHash);
    if (!user || !device || !user.mpinHash) {
      throw httpError(
        401,
        "This device is not registered. Please log in with your password.",
        "DEVICE_NOT_REGISTERED",
      );
    }

    assertActive(user);

    const given = Buffer.from(hashDeviceToken(bioToken));
    const stored = Buffer.from(device.bioTokenHash ?? "");
    if (stored.length !== given.length || !crypto.timingSafeEqual(given, stored)) {
      throw httpError(
        401,
        "Fingerprint login is no longer active. Please use your MPIN.",
        "BIOMETRIC_INVALID",
      );
    }

    device.lastUsedAt = new Date();
    await ensureAccount(user);
    await user.save();
    res.json({ token: signToken(user.id), user: user.toPublic() });
  }),
);

// Forget this device (used by "Switch account" on the MPIN screen)
router.post(
  "/device/forget",
  asyncHandler(async (req, res) => {
    const { deviceToken } = deviceSchema.parse(req.body);
    await User.updateOne(
      { "devices.tokenHash": hashDeviceToken(deviceToken) },
      { $pull: { devices: { tokenHash: hashDeviceToken(deviceToken) } } },
    );
    res.json({ message: "Device removed" });
  }),
);

// Step 1 of password reset: send a 6-digit OTP to a registered number's account.
// Unregistered numbers get a 404 so the app can tell the user to sign up
// (recoveryLimiter keeps this from being used to scan many numbers quickly).
// SHOW_DEV_OTP=true also returns the OTP (local testing only).
router.post(
  "/forgot-password",
  recoveryLimiter,
  asyncHandler(async (req, res) => {
    const { phone } = forgotSchema.parse(req.body);

    const user = await User.findOne({ phone });
    if (!user) {
      throw httpError(404, "This number is not registered. Please sign up first.");
    }
    assertActive(user);

    const wait = user.resetOtpSentAt
      ? user.resetOtpSentAt.getTime() + OTP_RESEND_MS - Date.now()
      : 0;
    if (wait > 0) {
      throw httpError(
        429,
        `Please wait ${Math.ceil(wait / 1000)}s before requesting another OTP`,
      );
    }

    const otp = String(crypto.randomInt(100000, 1000000));
    user.resetOtpHash = await bcrypt.hash(otp, 10);
    user.resetOtpExpires = new Date(Date.now() + OTP_TTL_MS);
    user.resetOtpSentAt = new Date();
    user.resetOtpAttempts = 0;
    await user.save();

    try {
      await deliverOtp(user, otp);
    } catch (err) {
      // Don't leave a live OTP the user never received
      user.resetOtpHash = null;
      user.resetOtpExpires = null;
      user.resetOtpSentAt = null;
      await user.save();
      throw err;
    }

    const body = { message: "OTP sent", resendAfter: OTP_RESEND_MS / 1000 };
    if (process.env.SHOW_DEV_OTP === "true") body.devOtp = otp;
    res.json(body);
  }),
);

// Step 2 of password reset: verify OTP and set a new password
router.post(
  "/reset-password",
  recoveryLimiter,
  asyncHandler(async (req, res) => {
    const { phone, otp, password } = resetPasswordSchema.parse(req.body);

    const user = await User.findOne({ phone });
    const invalid = httpError(400, "Invalid or expired OTP");
    if (!user || !user.resetOtpHash || user.resetOtpExpires < new Date()) {
      throw invalid;
    }
    if (user.resetOtpAttempts >= OTP_MAX_ATTEMPTS) {
      throw httpError(429, "Too many wrong OTPs. Request a new one.");
    }

    if (!(await bcrypt.compare(otp, user.resetOtpHash))) {
      user.resetOtpAttempts += 1;
      await user.save();
      throw invalid;
    }

    user.passwordHash = await bcrypt.hash(password, 10);
    user.resetOtpHash = null;
    user.resetOtpExpires = null;
    user.resetOtpAttempts = 0;
    // Like a real bank app: a password reset signs out every registered
    // device, so each one needs a password login and a new MPIN
    user.devices = [];
    user.mpinAttempts = 0;
    await user.save();

    res.json({ message: "Password updated. Please log in." });
  }),
);

// Set or reset the UPI PIN without being logged in (verifies the password)
router.post(
  "/reset-pin",
  recoveryLimiter,
  asyncHandler(async (req, res) => {
    const { phone, password, pin } = resetPinSchema.parse(req.body);

    const user = await User.findOne({ phone });
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      throw httpError(401, "Invalid phone or password");
    }
    assertActive(user);

    user.pinHash = await bcrypt.hash(pin, 10);
    user.pinAttempts = 0;
    user.pinLockedUntil = null;
    await user.save();

    res.json({ message: "PIN updated. Please log in." });
  }),
);

// Loads the logged-in user and checks their current password
async function userWithPassword(userId, password) {
  const user = await User.findById(userId);
  if (!user) throw httpError(404, "User not found");
  if (!(await bcrypt.compare(password, user.passwordHash))) {
    throw httpError(401, "Incorrect password", "WRONG_PASSWORD");
  }
  return user;
}

// Profile > Security, step 1: check the password, then email an OTP.
// SHOW_DEV_OTP=true also returns the OTP (local testing only).
router.post(
  "/security-otp",
  recoveryLimiter,
  auth,
  asyncHandler(async (req, res) => {
    const { purpose, password } = securityOtpSchema.parse(req.body);
    const user = await userWithPassword(req.userId, password);

    const wait = user.securityOtpSentAt
      ? user.securityOtpSentAt.getTime() + OTP_RESEND_MS - Date.now()
      : 0;
    if (wait > 0) {
      throw httpError(
        429,
        `Please wait ${Math.ceil(wait / 1000)}s before requesting another OTP`,
      );
    }

    const otp = String(crypto.randomInt(100000, 1000000));
    user.securityOtpHash = await bcrypt.hash(otp, 10);
    user.securityOtpPurpose = purpose;
    user.securityOtpExpires = new Date(Date.now() + OTP_TTL_MS);
    user.securityOtpSentAt = new Date();
    user.securityOtpAttempts = 0;
    await user.save();

    let sentTo;
    try {
      sentTo = await deliverOtp(user, otp, SECURITY_PURPOSES[purpose]);
    } catch (err) {
      // Don't leave a live OTP the user never received
      user.securityOtpHash = null;
      user.securityOtpPurpose = null;
      user.securityOtpExpires = null;
      user.securityOtpSentAt = null;
      await user.save();
      throw err;
    }

    const body = {
      message: "OTP sent",
      sentTo,
      resendAfter: OTP_RESEND_MS / 1000,
    };
    if (process.env.SHOW_DEV_OTP === "true") body.devOtp = otp;
    res.json(body);
  }),
);

// Profile > Security > Change password
router.post(
  "/change-password",
  recoveryLimiter,
  auth,
  asyncHandler(async (req, res) => {
    const { currentPassword, newPassword, otp } = changePasswordSchema.parse(
      req.body,
    );
    if (currentPassword === newPassword) {
      throw httpError(400, "New password must be different from the old one");
    }
    const user = await userWithPassword(req.userId, currentPassword);
    await checkSecurityOtp(user, otp, "password");
    user.passwordHash = await bcrypt.hash(newPassword, 10);
    await user.save();
    res.json({ message: "Your password has been changed." });
  }),
);

// Profile > Security > Set / reset UPI PIN (also unlocks a locked PIN)
router.post(
  "/change-pin",
  recoveryLimiter,
  auth,
  asyncHandler(async (req, res) => {
    const { password, pin, otp } = changePinSchema.parse(req.body);
    const user = await userWithPassword(req.userId, password);
    await checkSecurityOtp(user, otp, "pin");
    const hadPin = !!user.pinHash;
    user.pinHash = await bcrypt.hash(pin, 10);
    user.pinAttempts = 0;
    user.pinLockedUntil = null;
    await user.save();
    res.json({
      message: hadPin
        ? "Your UPI PIN has been changed."
        : "Your UPI PIN has been set.",
      user: user.toPublic(),
    });
  }),
);

// Profile > Security > Set / reset MPIN. Registered phones stay
// registered; they just use the new MPIN from now on.
router.post(
  "/change-mpin",
  recoveryLimiter,
  auth,
  asyncHandler(async (req, res) => {
    const { password, mpin, otp } = changeMpinSchema.parse(req.body);
    const user = await userWithPassword(req.userId, password);
    await checkSecurityOtp(user, otp, "mpin");
    const hadMpin = !!user.mpinHash;
    user.mpinHash = await bcrypt.hash(mpin, 10);
    user.mpinAttempts = 0;
    await user.save();
    res.json({
      message: hadMpin
        ? "Your MPIN has been changed. Use the new MPIN to log in."
        : "Your MPIN has been set.",
      user: user.toPublic(),
    });
  }),
);

module.exports = router;
