const { ZodError } = require("zod");

module.exports = (err, req, res, next) => {
  if (err instanceof ZodError) {
    return res.status(400).json({
      message: err.issues[0]?.message || "Invalid input",
    });
  }
  if (err.code === 11000) {
    return res.status(409).json({ message: "Already exists" });
  }
  const status = err.status || 500;
  if (status === 500) console.error(err);
  res.status(status).json({
    message: status === 500 ? "Something went wrong" : err.message,
    ...(status !== 500 && err.errorCode && { code: err.errorCode }),
  });
};
