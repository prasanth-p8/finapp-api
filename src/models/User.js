const mongoose = require("mongoose");

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    phone: { type: String, required: true, unique: true },
    // Optional for accounts created before email was added; required at register
    email: { type: String, lowercase: true, trim: true, unique: true, sparse: true },
    passwordHash: { type: String, required: true },
    upiId: { type: String, required: true, unique: true },
    avatar: { type: String, default: null }, // small square photo as a data URI
    // Savings account + demo debit card; older accounts get these via ensureAccount
    accountNumber: { type: String, unique: true, sparse: true },
    debitCard: {
      number: { type: String, unique: true, sparse: true },
      expiry: { type: String }, // MM/YY
    },
    pinHash: { type: String, default: null },
    pinAttempts: { type: Number, default: 0 },
    pinLockedUntil: { type: Date, default: null },
    resetOtpHash: { type: String, default: null },
    resetOtpExpires: { type: Date, default: null },
    resetOtpSentAt: { type: Date, default: null },
    resetOtpAttempts: { type: Number, default: 0 },
    balance: { type: Number, default: 1000000 }, // paise
  },
  { timestamps: true },
);

userSchema.methods.toPublic = function () {
  return {
    id: this._id,
    name: this.name,
    phone: this.phone,
    email: this.email ?? null,
    upiId: this.upiId,
    accountNumber: this.accountNumber ?? null,
    balance: this.balance,
    hasPin: !!this.pinHash,
  };
};

module.exports = mongoose.model("User", userSchema);
