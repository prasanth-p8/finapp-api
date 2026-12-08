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
    // Changes whenever the photo changes, so cached copies in other users'
    // apps (recent contacts) refresh
    avatarUpdatedAt: { type: Date, default: null },
    // Savings account + demo debit card; older accounts get these via ensureAccount
    accountNumber: { type: String, unique: true, sparse: true },
    debitCard: {
      number: { type: String, unique: true, sparse: true },
      expiry: { type: String }, // MM/YY
    },
    pinHash: { type: String, default: null },
    pinAttempts: { type: Number, default: 0 },
    pinLockedUntil: { type: Date, default: null },
    // Login MPIN (6 digits) used to unlock the app on a registered device.
    // Separate from the 4-digit UPI PIN that approves payments.
    mpinHash: { type: String, default: null },
    mpinAttempts: { type: Number, default: 0 },
    // Devices registered after a password login; the app keeps the raw token,
    // we keep only its SHA-256 hash
    devices: {
      type: [
        {
          tokenHash: { type: String, required: true },
          createdAt: { type: Date, default: Date.now },
          lastUsedAt: { type: Date, default: Date.now },
          // Fingerprint/face login: hash of a second secret the app keeps
          // behind the phone's biometric prompt (null when turned off)
          bioTokenHash: { type: String, default: null },
        },
      ],
      default: [],
    },
    resetOtpHash: { type: String, default: null },
    resetOtpExpires: { type: Date, default: null },
    resetOtpSentAt: { type: Date, default: null },
    resetOtpAttempts: { type: Number, default: 0 },
    // OTP for Profile > Security changes; purpose is "password", "pin" or
    // "mpin", so an OTP sent for one change can't be used for another
    securityOtpHash: { type: String, default: null },
    securityOtpPurpose: { type: String, default: null },
    securityOtpExpires: { type: Date, default: null },
    securityOtpSentAt: { type: Date, default: null },
    securityOtpAttempts: { type: Number, default: 0 },
    balance: { type: Number, default: 1000000 }, // paise
    // "deactivated" blocks login and payments but keeps every record;
    // only the bank (at a branch) can set it back to "active"
    status: {
      type: String,
      enum: ["active", "deactivated"],
      default: "active",
    },
    deactivatedAt: { type: Date, default: null },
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
    hasMpin: !!this.mpinHash,
  };
};

userSchema.index({ "devices.tokenHash": 1 });

module.exports = mongoose.model("User", userSchema);
