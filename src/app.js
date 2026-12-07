const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const errorHandler = require("./middleware/errorHandler");

const app = express();
app.set("trust proxy", 1); // Render sits behind a proxy
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "400kb" })); // room for a profile photo

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: "Too many requests. Please try again later." },
});

app.get("/health", (req, res) => res.json({ status: "ok" }));
app.use("/auth", require("./routes/auth"));
app.use("/users", require("./routes/users"));
app.use("/support", require("./routes/support"));
app.use("/transactions", require("./routes/transactions"));
app.use((req, res) => res.status(404).json({ message: "Route not found" }));
app.use(errorHandler);

module.exports = app;
