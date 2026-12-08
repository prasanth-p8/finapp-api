// Deactivated accounts keep all their data, but can't log in, pay or
// receive money until the bank re-activates them at a branch.
const httpError = require("./httpError");

const DEACTIVATED_MESSAGE =
  "This is a deactivated account. To activate it, please visit the nearest branch.";

const isDeactivated = (user) => user?.status === "deactivated";

function assertActive(user) {
  if (isDeactivated(user)) {
    throw httpError(403, DEACTIVATED_MESSAGE, "ACCOUNT_DEACTIVATED");
  }
}

module.exports = { DEACTIVATED_MESSAGE, isDeactivated, assertActive };
