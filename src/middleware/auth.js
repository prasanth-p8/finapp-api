const jwt = require("jsonwebtoken");
const httpError = require("../utils/httpError");
const User = require("../models/User");
const { DEACTIVATED_MESSAGE } = require("../utils/accountStatus");

module.exports = async (req, res, next) => {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return next(httpError(401, "Not authenticated", "TOKEN_INVALID"));

  let payload;
  try {
    payload = jwt.verify(token, process.env.JWT_SECRET);
  } catch {
    return next(
      httpError(401, "Session expired. Please log in again.", "TOKEN_INVALID"),
    );
  }

  // A session issued before the account was deactivated stops working at once
  try {
    const user = await User.findById(payload.sub).select("status").lean();
    if (user?.status === "deactivated") {
      return next(httpError(403, DEACTIVATED_MESSAGE, "ACCOUNT_DEACTIVATED"));
    }
  } catch (err) {
    return next(err);
  }

  req.userId = payload.sub;
  next();
};
