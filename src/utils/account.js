// account.js — savings account number and demo debit card for each user.
// Generated at register; older accounts get them the first time ensureAccount runs.
const crypto = require("crypto");
const User = require("../models/User");

// Demo bank details (not a real bank / card network)
const IFSC = process.env.BANK_IFSC || "FNAP0001001";
const BRANCH = process.env.BANK_BRANCH || "FinApp Digital Branch, Chennai";

const digits = (n) =>
  Array.from({ length: n }, () => crypto.randomInt(0, 10)).join("");

async function uniqueValue(field, make) {
  let value = make();
  while (await User.exists({ [field]: value })) value = make();
  return value;
}

// 12-digit savings account number, never starting with 0
const newAccountNumber = () =>
  uniqueValue("accountNumber", () => String(crypto.randomInt(1, 10)) + digits(11));

// 16-digit demo card number on the unused "8" prefix, valid for 5 years
const newDebitCard = async () => {
  const exp = new Date();
  exp.setFullYear(exp.getFullYear() + 5);
  return {
    number: await uniqueValue("debitCard.number", () => "8" + digits(15)),
    expiry: `${String(exp.getMonth() + 1).padStart(2, "0")}/${String(exp.getFullYear()).slice(-2)}`,
  };
};

async function ensureAccount(user) {
  let changed = false;
  if (!user.accountNumber) {
    user.accountNumber = await newAccountNumber();
    changed = true;
  }
  if (!user.debitCard?.number) {
    user.debitCard = await newDebitCard();
    changed = true;
  }
  if (changed) await user.save();
  return user;
}

module.exports = { IFSC, BRANCH, newAccountNumber, newDebitCard, ensureAccount };
