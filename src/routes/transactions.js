const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { z } = require("zod");

const User = require("../models/User");
const Transaction = require("../models/Transaction");
const auth = require("../middleware/auth");
const httpError = require("../utils/httpError");
const asyncHandler = require("../utils/asyncHandler");
const { photoUrls } = require("../utils/photos");

const router = express.Router();
router.use(auth);

const MAX_PIN_ATTEMPTS = 3;
const LOCK_MINUTES = 15;

const sendSchema = z.object({
  toUpi: z.string().trim().toLowerCase().min(3, "UPI ID is required"),
  amount: z
    .number({ invalid_type_error: "Amount must be a number" })
    .positive("Amount must be greater than 0")
    .max(100000, "Maximum per transaction is ₹1,00,000")
    .refine(
      (v) => Math.abs(v * 100 - Math.round(v * 100)) < 1e-6,
      "Maximum 2 decimal places",
    ),
  note: z.string().trim().max(60, "Note is too long").optional().default(""),
  pin: z.string().regex(/^\d{4}$/, "PIN must be 4 digits"),
});

const listSchema = z.object({
  type: z.enum(["sent", "received"]).optional(),
  search: z.string().trim().optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(50).default(20),
});

const newTxnId = () =>
  "FIN" + crypto.randomBytes(6).toString("hex").toUpperCase();

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

async function verifyPin(user, pin) {
  if (!user.pinHash) throw httpError(400, "Set your UPI PIN first");

  if (user.pinLockedUntil && user.pinLockedUntil > new Date()) {
    const mins = Math.ceil((user.pinLockedUntil - new Date()) / 60000);
    throw httpError(423, `PIN locked. Try again in ${mins} minute(s)`);
  }

  const ok = await bcrypt.compare(pin, user.pinHash);
  if (ok) {
    if (user.pinAttempts !== 0 || user.pinLockedUntil) {
      user.pinAttempts = 0;
      user.pinLockedUntil = null;
      await user.save();
    }
    return;
  }

  user.pinAttempts += 1;
  if (user.pinAttempts >= MAX_PIN_ATTEMPTS) {
    user.pinLockedUntil = new Date(Date.now() + LOCK_MINUTES * 60000);
    user.pinAttempts = 0;
    await user.save();
    throw httpError(
      423,
      `Too many wrong attempts. PIN locked for ${LOCK_MINUTES} minutes`,
    );
  }
  await user.save();
  const left = MAX_PIN_ATTEMPTS - user.pinAttempts;
  throw httpError(401, `Wrong PIN. ${left} attempt(s) left`);
}

async function recordFailure(sender, receiver, amount, note, reason) {
  await Transaction.create({
    txnId: newTxnId(),
    from: sender._id,
    to: receiver._id,
    fromName: sender.name,
    fromUpi: sender.upiId,
    toName: receiver.name,
    toUpi: receiver.upiId,
    amount,
    note,
    status: "failed",
    failureReason: reason,
  });
}

// POST /transactions/send
router.post(
  "/send",
  asyncHandler(async (req, res) => {
    const body = sendSchema.parse(req.body);
    const amount = Math.round(body.amount * 100); // paise

    const sender = await User.findById(req.userId);
    if (!sender) throw httpError(404, "User not found");

    // PIN check happens outside the DB transaction so wrong-attempt
    // counts are saved even when the payment fails.
    await verifyPin(sender, body.pin);

    const receiver = await User.findOne({ upiId: body.toUpi });
    if (!receiver) throw httpError(404, "Receiver UPI ID not found");
    if (receiver.status === "deactivated") {
      throw httpError(400, "This account is not active and cannot receive money");
    }
    if (receiver.id === sender.id) {
      throw httpError(400, "You cannot send money to yourself");
    }

    // Optional random "bank server down" failure for demo purposes
    if (process.env.SIMULATE_FAILURES === "true" && Math.random() < 0.1) {
      await recordFailure(
        sender,
        receiver,
        amount,
        body.note,
        "Bank server unavailable",
      );
      throw httpError(503, "Bank server unavailable. Please try again");
    }

    const session = await mongoose.startSession();
    let txn;
    let newBalance;

    try {
      await session.withTransaction(async () => {
        // Debit only if the balance is enough (atomic check + update)
        const debited = await User.findOneAndUpdate(
          { _id: sender._id, balance: { $gte: amount } },
          { $inc: { balance: -amount } },
          { new: true, session },
        );
        if (!debited) throw httpError(400, "Insufficient balance");

        await User.updateOne(
          { _id: receiver._id },
          { $inc: { balance: amount } },
          { session },
        );

        const [created] = await Transaction.create(
          [
            {
              txnId: newTxnId(),
              from: sender._id,
              to: receiver._id,
              fromName: sender.name,
              fromUpi: sender.upiId,
              toName: receiver.name,
              toUpi: receiver.upiId,
              amount,
              note: body.note,
              status: "success",
            },
          ],
          { session },
        );

        txn = created;
        newBalance = debited.balance;
      });
    } catch (err) {
      if (err.status === 400 && err.message === "Insufficient balance") {
        await recordFailure(
          sender,
          receiver,
          amount,
          body.note,
          "Insufficient balance",
        );
      }
      throw err;
    } finally {
      await session.endSession();
    }

    res.status(201).json({
      transaction: {
        txnId: txn.txnId,
        status: txn.status,
        amount: txn.amount,
        toName: txn.toName,
        toUpi: txn.toUpi,
        note: txn.note,
        createdAt: txn.createdAt,
      },
      balance: newBalance,
    });
  }),
);

// The other person in a transaction (from the viewer's side)
const otherParty = (t, userId) =>
  String(t.from) === String(userId) ? t.to : t.from;

// photos: optional Map(userId -> photo link) from photoUrls()
function shape(t, userId, photos) {
  const sent = String(t.from) === String(userId);
  return {
    txnId: t.txnId,
    direction: sent ? "sent" : "received",
    status: t.status,
    failureReason: t.failureReason,
    amount: t.amount,
    note: t.note,
    counterpartyName: sent ? t.toName : t.fromName,
    counterpartyUpi: sent ? t.toUpi : t.fromUpi,
    counterpartyPhotoUrl: photos?.get(String(otherParty(t, userId))) ?? null,
    createdAt: t.createdAt,
  };
}

// GET /transactions?type=sent|received&search=&page=1&limit=20
router.get(
  "/",
  asyncHandler(async (req, res) => {
    const { type, search, page, limit } = listSchema.parse(req.query);
    const uid = new mongoose.Types.ObjectId(req.userId);

    const sentQ = { from: uid };
    const receivedQ = { to: uid, status: "success" }; // receivers never see failed attempts

    let filter;
    if (type === "sent") filter = sentQ;
    else if (type === "received") filter = receivedQ;
    else filter = { $or: [sentQ, receivedQ] };

    if (search) {
      const rx = new RegExp(escapeRegex(search), "i");
      filter = {
        $and: [
          filter,
          {
            $or: [
              { toName: rx },
              { fromName: rx },
              { toUpi: rx },
              { fromUpi: rx },
              { note: rx },
            ],
          },
        ],
      };
    }

    const [items, total] = await Promise.all([
      Transaction.find(filter)
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .lean(),
      Transaction.countDocuments(filter),
    ]);

    const photos = await photoUrls(items.map((t) => otherParty(t, req.userId)));

    res.json({
      page,
      limit,
      total,
      items: items.map((t) => shape(t, req.userId, photos)),
    });
  }),
);

// GET /transactions/recent-contacts
// People you most recently paid or received money from (newest first),
// with their current name and UPI ID. Deactivated accounts are left out
// because they can't receive money. (Must stay above "/:txnId".)
router.get(
  "/recent-contacts",
  asyncHandler(async (req, res) => {
    const uid = new mongoose.Types.ObjectId(req.userId);

    const recent = await Transaction.aggregate([
      { $match: { $or: [{ from: uid }, { to: uid, status: "success" }] } },
      { $sort: { createdAt: -1 } },
      { $limit: 200 }, // only look at recent activity
      {
        $project: {
          other: { $cond: [{ $eq: ["$from", uid] }, "$to", "$from"] },
          createdAt: 1,
        },
      },
      { $match: { other: { $ne: uid } } },
      { $group: { _id: "$other", last: { $first: "$createdAt" } } },
      { $sort: { last: -1 } },
      { $limit: 10 },
    ]);

    const ids = recent.map((r) => r._id);
    const [users, photos] = await Promise.all([
      User.find({ _id: { $in: ids }, status: { $ne: "deactivated" } })
        .select("name upiId")
        .lean(),
      photoUrls(ids),
    ]);
    const byId = new Map(users.map((u) => [String(u._id), u]));

    const contacts = recent
      .map((r) => {
        const id = String(r._id);
        const u = byId.get(id);
        if (!u) return null;
        return {
          name: u.name,
          upiId: u.upiId,
          lastAt: r.last,
          // Relative to the API; null shows the initial instead
          photoUrl: photos.get(id) ?? null,
        };
      })
      .filter(Boolean);

    res.json({ contacts });
  }),
);

// GET /transactions/:txnId
router.get(
  "/:txnId",
  asyncHandler(async (req, res) => {
    const t = await Transaction.findOne({ txnId: req.params.txnId }).lean();
    const uid = String(req.userId);
    const involved =
      t &&
      (String(t.from) === uid ||
        (String(t.to) === uid && t.status === "success"));
    if (!involved) throw httpError(404, "Transaction not found");
    const photos = await photoUrls([otherParty(t, req.userId)]);
    res.json({ transaction: shape(t, req.userId, photos) });
  }),
);

module.exports = router;
