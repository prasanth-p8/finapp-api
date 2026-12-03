const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { z } = require("zod");

const User = require("../models/User");
const auth = require("../middleware/auth");
const httpError = require("../utils/httpError");
const asyncHandler = require("../utils/asyncHandler");

const router = express.Router();

const registerSchema = z.object({
  name: z.string().trim().min(2, "Name is too short"),
  phone: z.string().regex(/^\d{10}$/, "Phone must be 10 digits"),
  password: z.string().min(6, "Password must be at least 6 characters"),
});

const loginSchema = z.object({
  phone: z.string().regex(/^\d{10}$/, "Phone must be 10 digits"),
  password: z.string().min(1, "Password is required"),
});

const pinSchema = z.object({
  pin: z.string().regex(/^\d{4}$/, "PIN must be 4 digits"),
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
    const { name, phone, password } = registerSchema.parse(req.body);

    if (await User.exists({ phone })) {
      throw httpError(409, "Phone number already registered");
    }

    const user = await User.create({
      name,
      phone,
      passwordHash: await bcrypt.hash(password, 10),
      upiId: await generateUpiId(name),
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

    res.json({ token: signToken(user.id), user: user.toPublic() });
  }),
);

router.get(
  "/me",
  auth,
  asyncHandler(async (req, res) => {
    const user = await User.findById(req.userId);
    if (!user) throw httpError(404, "User not found");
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

module.exports = router;
