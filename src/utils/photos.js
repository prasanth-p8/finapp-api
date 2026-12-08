// Profile photo links for other users (served by GET /users/avatar/:id).
// Looks up which users have a photo without loading the photos themselves.
const User = require("../models/User");

const photoPath = (id, updatedAt) =>
  `/users/avatar/${id}?v=${updatedAt ? new Date(updatedAt).getTime() : 0}`;

// ids -> Map(userId string -> photo link); users without a photo (or
// deactivated) are left out, so the app shows their initial
async function photoUrls(ids) {
  const unique = [...new Set(ids.map(String))];
  if (unique.length === 0) return new Map();
  const users = await User.find({
    _id: { $in: unique },
    avatar: { $ne: null },
    status: { $ne: "deactivated" },
  })
    .select("_id avatarUpdatedAt")
    .lean();
  return new Map(
    users.map((u) => [String(u._id), photoPath(u._id, u.avatarUpdatedAt)]),
  );
}

module.exports = { photoUrls };
