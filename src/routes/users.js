const express = require("express");
const { z } = require("zod");
const User = require("../models/User");
const auth = require("../middleware/auth");
const httpError = require("../utils/httpError");
const asyncHandler = require("../utils/asyncHandler");
const { IFSC, BRANCH, ensureAccount } = require("../utils/account");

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
    const user = await User.findByIdAndUpdate(req.userId, { avatar }, { new: true });
    if (!user) throw httpError(404, "User not found");
    res.json({ avatar: user.avatar });
  }),
);

// DELETE /users/avatar — remove profile photo (back to initial)
router.delete(
  "/avatar",
  asyncHandler(async (req, res) => {
    const user = await User.findByIdAndUpdate(req.userId, { avatar: null });
    if (!user) throw httpError(404, "User not found");
    res.json({ avatar: null });
  }),
);

// GET /users/lookup?upi=name@finapp
router.get(
  "/lookup",
  asyncHandler(async (req, res) => {
    const upi = String(req.query.upi || "")
      .trim()
      .toLowerCase();
    if (!upi) throw httpError(400, "UPI ID is required");

    const user = await User.findOne({ upiId: upi });
    if (!user) throw httpError(404, "UPI ID not found");

    res.json({ name: user.name, upiId: user.upiId });
  }),
);

module.exports = router;
