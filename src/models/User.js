const mongoose = require("mongoose");

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    phone: { type: String, required: true, unique: true },
    passwordHash: { type: String, required: true },
    upiId: { type: String, required: true, unique: true },
    pinHash: { type: String, default: null },
    pinAttempts: { type: Number, default: 0 },
    pinLockedUntil: { type: Date, default: null },
    balance: { type: Number, default: 1000000 }, // paise
  },
  { timestamps: true },
);

userSchema.methods.toPublic = function () {
  return {
    id: this._id,
    name: this.name,
    phone: this.phone,
    upiId: this.upiId,
    balance: this.balance,
    hasPin: !!this.pinHash,
  };
};

module.exports = mongoose.model("User", userSchema);
