const jwt = require('jsonwebtoken');

function createRoleGuard(secret, revokedTokens) {
  return (...roles) =>
    (req, res, next) => {
      let user;
      try {
        const auth = req.headers.authorization || '';
        const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
        user = jwt.verify(token, secret, { algorithms: ['HS256'] });
      } catch {
        return res.status(401).json({ error: 'login karo' });
      }
      if (user.jti && revokedTokens && revokedTokens.get(user.jti)) {
        return res.status(401).json({ error: 'session revoked, dobara login karo' });
      }
      req.user = user;
      if (!roles.includes(user.role)) {
        return res.status(403).json({ error: 'permission nahi hai' });
      }
      return next();
    };
}

module.exports = { createRoleGuard };
