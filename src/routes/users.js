const express = require("express");
const User = require("../models/User");
const auth = require("../middleware/auth");
const httpError = require("../utils/httpError");
const asyncHandler = require("../utils/asyncHandler");

const router = express.Router();
router.use(auth);

// GET /users/wallet
router.get(
  "/wallet",
  asyncHandler(async (req, res) => {
    const user = await User.findById(req.userId);
    if (!user) throw httpError(404, "User not found");
    res.json({
      name: user.name,
      upiId: user.upiId,
      balance: user.balance, // paise
    });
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
