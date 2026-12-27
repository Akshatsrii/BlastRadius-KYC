const jwt = require('jsonwebtoken');

const EXPECTED_ISSUER = 'blastradius-kyc';
const EXPECTED_AUDIENCE = 'blastradius-api';

function createRoleGuard(secret, revokedTokens) {
  return (...roles) =>
    (req, res, next) => {
      let user;
      try {
        const auth = req.headers.authorization || '';
        const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
        user = jwt.verify(token, secret, { algorithms: ['HS256'] });
      } catch {
        return res.status(401).json({ error: 'Authentication required' });
      }

      if (user.iss && user.iss !== EXPECTED_ISSUER) {
        return res.status(401).json({ error: 'Invalid token issuer' });
      }
      if (user.aud && user.aud !== EXPECTED_AUDIENCE) {
        return res.status(401).json({ error: 'Invalid token audience' });
      }
      if (user.jti && revokedTokens && revokedTokens.get(user.jti)) {
        return res.status(401).json({ error: 'Session revoked, please sign in again' });
      }
      if (revokedTokens && user.username) {
        const revokedBefore = revokedTokens.get(`user:${user.username}:revokedBefore`);
        if (revokedBefore && (!user.iat || user.iat * 1000 <= revokedBefore)) {
          return res.status(401).json({ error: 'Credentials rotated, please sign in again' });
        }
      }

      req.user = user;
      if (!roles.includes(user.role)) {
        return res.status(403).json({ error: 'Insufficient permissions' });
      }
      return next();
    };
}

module.exports = { createRoleGuard, EXPECTED_ISSUER, EXPECTED_AUDIENCE };
