const mongoose = require("mongoose");

const transactionSchema = new mongoose.Schema(
  {
    txnId: { type: String, required: true, unique: true },
    from: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    to: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    fromName: String,
    fromUpi: String,
    toName: String,
    toUpi: String,
    amount: { type: Number, required: true }, // paise
    note: { type: String, default: "" },
    status: { type: String, enum: ["success", "failed"], required: true },
    failureReason: { type: String, default: null },
  },
  { timestamps: true },
);

transactionSchema.index({ from: 1, createdAt: -1 });
transactionSchema.index({ to: 1, createdAt: -1 });

module.exports = mongoose.model("Transaction", transactionSchema);
