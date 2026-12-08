// httpError.js
// `code` is an optional machine-readable reason the app can act on
// (e.g. TOKEN_EXPIRED, DEVICE_NOT_REGISTERED)
module.exports = (status, message, code) =>
  Object.assign(new Error(message), { status, ...(code && { errorCode: code }) });
