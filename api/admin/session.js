const { cors, rejectMethod, send, verifySession } = require("../../lib/admin-auth");

module.exports = function handler(req, res) {
  cors(req, res);
  if (rejectMethod(req, res, ["GET"])) return;
  return send(req, res, 200, { authenticated: verifySession(req) });
};
