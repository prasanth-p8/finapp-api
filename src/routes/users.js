const express = require("express");
const { z } = require("zod");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const auth = require("../middleware/auth");
const httpError = require("../utils/httpError");
const asyncHandler = require("../utils/asyncHandler");
const { IFSC, BRANCH, ensureAccount } = require("../utils/account");
const { isDeactivated } = require("../utils/accountStatus");
const { photoUrls } = require("../utils/photos");
const { checkSecurityOtp } = require("../utils/securityOtp");

const router = express.Router();
router.use(auth);

// GET /users/wallet
router.get(
  "/wallet",
  asyncHandler(async (req, res) => {
    const user = await User.findById(req.userId);
    if (!user) throw httpError(404, "User not found");
    await ensureAccount(user);
    res.json({
      name: user.name,
      upiId: user.upiId,
      accountNumber: user.accountNumber,
      balance: user.balance, // paise
    });
  }),
);

// GET /users/account — full account details and debit card
router.get(
  "/account",
  asyncHandler(async (req, res) => {
    const user = await User.findById(req.userId);
    if (!user) throw httpError(404, "User not found");
    await ensureAccount(user);
    res.json({
      name: user.name,
      accountNumber: user.accountNumber,
      accountType: "Savings",
      ifsc: IFSC,
      branch: BRANCH,
      upiId: user.upiId,
      phone: user.phone,
      email: user.email ?? null,
      openedAt: user.createdAt,
      avatar: user.avatar ?? null,
      balance: user.balance, // paise
      // Set while the UPI PIN is locked after too many wrong tries
      pinLockedUntil:
        user.pinLockedUntil && user.pinLockedUntil > new Date()
          ? user.pinLockedUntil
          : null,
      debitCard: {
        number: user.debitCard.number,
        expiry: user.debitCard.expiry,
        holder: user.name.toUpperCase(),
      },
    });
  }),
);

// PUT /users/avatar { avatar: "data:image/jpeg;base64,..." } — set profile photo
const avatarSchema = z.object({
  avatar: z
    .string()
    .regex(/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/, "Invalid image")
    .max(300_000, "Photo is too large. Please choose a smaller one."),
});

router.put(
  "/avatar",
  asyncHandler(async (req, res) => {
    const { avatar } = avatarSchema.parse(req.body);
    const user = await User.findByIdAndUpdate(
      req.userId,
      { avatar, avatarUpdatedAt: new Date() },
      { new: true },
    );
    if (!user) throw httpError(404, "User not found");
    res.json({ avatar: user.avatar });
  }),
);

// GET /users/avatar/:userId — another user's profile photo as an image,
// used for the photos in "Recent" on the Send money screen. Logged-in
// users only; the app caches it until the photo changes (?v=...).
router.get(
  "/avatar/:userId",
  asyncHandler(async (req, res) => {
    const { userId } = req.params;
    if (!/^[a-f\d]{24}$/i.test(userId)) throw httpError(404, "No photo");

    const user = await User.findById(userId).select("avatar status").lean();
    const match = /^data:(image\/(?:jpeg|png|webp));base64,(.+)$/.exec(
      user?.status === "deactivated" ? "" : user?.avatar ?? "",
    );
    if (!match) throw httpError(404, "No photo");

    res.set("Content-Type", match[1]);
    res.set("Cache-Control", "private, max-age=604800"); // 7 days
    res.send(Buffer.from(match[2], "base64"));
  }),
);

// DELETE /users/avatar — remove profile photo (back to initial)
router.delete(
  "/avatar",
  asyncHandler(async (req, res) => {
    const user = await User.findByIdAndUpdate(req.userId, {
      avatar: null,
      avatarUpdatedAt: new Date(),
    });
    if (!user) throw httpError(404, "User not found");
    res.json({ avatar: null });
  }),
);

// GET /users/lookup?upi=name@finapp   or   /users/lookup?phone=9876543210
// Finds who to pay by UPI ID or by their registered mobile number.
// Returns the receiver's name and UPI ID (payments still go to the UPI ID).
router.get(
  "/lookup",
  asyncHandler(async (req, res) => {
    const upi = String(req.query.upi || "")
      .trim()
      .toLowerCase();
    // Accept "98765 43210", "+91 9876543210" or "09876543210"
    let phone = String(req.query.phone || "").replace(/\D/g, "");
    if (phone.length === 12 && phone.startsWith("91")) phone = phone.slice(2);
    if (phone.length === 11 && phone.startsWith("0")) phone = phone.slice(1);

    let user;
    if (upi) {
      user = await User.findOne({ upiId: upi });
      if (!user) throw httpError(404, "UPI ID not found");
    } else if (req.query.phone !== undefined) {
      if (!/^\d{10}$/.test(phone)) {
        throw httpError(400, "Enter a valid 10-digit mobile number");
      }
      user = await User.findOne({ phone });
      if (!user) {
        throw httpError(404, "No FinApp account is linked to this mobile number");
      }
    } else {
      throw httpError(400, "Enter a UPI ID or mobile number");
    }
    if (String(user._id) === String(req.userId)) {
      throw httpError(400, "You cannot send money to yourself");
    }
    if (isDeactivated(user)) {
      throw httpError(400, "This account is not active and cannot receive money");
    }

    const photos = await photoUrls([user._id]);
    res.json({
      name: user.name,
      upiId: user.upiId,
      photoUrl: photos.get(String(user._id)) ?? null,
    });
  }),
);

// POST /users/deactivate  { password, otp }
// The OTP comes from POST /auth/security-otp with purpose "deactivate".
// Deactivates the account without deleting anything: balance, transactions
// and profile stay in the database. Every login (password, MPIN, fingerprint)
// and any open session is then refused with the "visit the nearest branch"
// message.
// Re-activation is done by the bank at a branch (not through the app).
const deactivateSchema = z.object({
  password: z.string().min(1, "Enter your password to confirm"),
  otp: z
    .string({ error: "Enter the 6-digit OTP" })
    .regex(/^\d{6}$/, "Enter the 6-digit OTP"),
});

router.post(
  "/deactivate",
  asyncHandler(async (req, res) => {
    const { password, otp } = deactivateSchema.parse(req.body);
    const user = await User.findById(req.userId);
    if (!user) throw httpError(404, "User not found");
    if (!(await bcrypt.compare(password, user.passwordHash))) {
      throw httpError(401, "Incorrect password", "WRONG_PASSWORD");
    }
    await checkSecurityOtp(user, otp, "deactivate");

    user.status = "deactivated";
    user.deactivatedAt = new Date();
    await user.save();

    res.json({
      message:
        "Your account has been deactivated. To activate it again, please visit the nearest branch.",
    });
  }),
);

module.exports = router;
