const express = require("express");

const router = express.Router();

// GET /support — public contact details and safety tips shown on the login screen.
// Contact values come from env so they can change without a release.
router.get("/", (req, res) => {
  res.json({
    contact: {
      whatsapp: process.env.SUPPORT_WHATSAPP || "919000000000",
      phone: process.env.SUPPORT_PHONE || "+91 90000 00000",
      email: process.env.SUPPORT_EMAIL || "support@finapp.example",
      address: process.env.SUPPORT_ADDRESS || "FinApp HQ, Chennai, Tamil Nadu, India",
    },
    dos: [
      "Keep your UPI PIN secret — memorise it, don't write it down",
      "Check the receiver's name before you pay",
      "Use only the official FinApp app to make payments",
      "Lock your phone with a screen lock or fingerprint",
      "Log out on shared or borrowed phones",
    ],
    donts: [
      "Never share your PIN, password or OTP — not even with FinApp staff",
      "Don't enter your PIN to receive money — PIN is only for paying",
      "Don't scan QR codes from unknown people to 'get' money",
      "Don't install screen-sharing apps when someone asks you to",
      "Don't click payment links from unknown SMS or WhatsApp messages",
    ],
  });
});

module.exports = router;
