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

const signToken = (userId) =>
  jwt.sign({ sub: userId }, process.env.JWT_SECRET, { expiresIn: "7d" });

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
  asyncHandler(async (req, res) => {
    const { phone, password } = loginSchema.parse(req.body);

    const user = await User.findOne({ phone });
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      throw httpError(401, "Invalid phone or password");
    }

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

    user.pinHash = await bcrypt.hash(pin, 10);
    user.pinAttempts = 0;
    user.pinLockedUntil = null;
    await user.save();

    res.json({ message: "PIN set", user: user.toPublic() });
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

    user.pinHash = await bcrypt.hash(pin, 10);
    user.pinAttempts = 0;
    user.pinLockedUntil = null;
    await user.save();

    res.json({ message: "PIN updated. Please log in." });
  }),
);

module.exports = router;
