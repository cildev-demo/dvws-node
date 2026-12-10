const users = require('./users');
const notes = require('./notes');
const passphrase = require('./passphrase');
const files = require('./files');
const integrations = require('./integrations');
const supportTickets = require('./support-tickets');
const resourceStore = require('./resource-store');
const { validateToken } = require('../middleware/auth');

function requireDirectoryAdmin(req, res, next) {
  const permissions = Array.isArray(req.identity && req.identity.permissions) ? req.identity.permissions : [];
  if (!permissions.includes('user:admin')) {
    return res.status(403).send({ error: 'Forbidden: Admin only' });
  }
  next();
}

module.exports = (router) => {
  router.use('/v2/users/ldap-search', validateToken, requireDirectoryAdmin);
  users(router);
  notes(router);
  passphrase(router);
  files(router);
  integrations(router);
  supportTickets(router);
  resourceStore(router);
  return router;
};
