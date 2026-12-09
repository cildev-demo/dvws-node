const jwt = require('jsonwebtoken');

module.exports = {
  validateToken: (req, res, next) => {
    const header = req.headers && req.headers.authorization;
    if (!header) {
      return res.status(401).send({ error: 'Authentication error. Token required.', status: 401 });
    }
    const parts = typeof header === 'string' ? header.split(' ') : [];
    const token = parts.length === 2 && parts[0] === 'Bearer' && parts[1] ? parts[1] : null;
    if (!token) {
      return res.status(401).send({ error: 'Authentication error. Invalid token.' });
    }
    try {
      const result = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
      req.decoded = result;
      req.identity = result;
      next();
    } catch (err) {
      return res.status(401).send({ error: 'Authentication error. Invalid token.' });
    }
  }
};
