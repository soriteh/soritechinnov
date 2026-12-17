const { cors, rejectMethod, send, clearSessionCookie } = require("../../lib/admin-auth");

module.exports = function handler(req, res) {
  cors(req, res);
  if (rejectMethod(req, res, ["POST"])) return;
  clearSessionCookie(res);
  return send(req, res, 200, { authenticated: false });
};
