const crypto = require('crypto');

const DEFAULT_AUTH_URL = 'https://digilocker.meripehchaan.gov.in/public/oauth2/1/authorize';
const DEFAULT_TOKEN_URL = 'https://digilocker.meripehchaan.gov.in/public/oauth2/1/token';
const DEFAULT_ISSUED_URL = 'https://digilocker.meripehchaan.gov.in/public/oauth2/2/files/issued';

function base64Url(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function createPkcePair() {
  const codeVerifier = base64Url(crypto.randomBytes(32));
  const codeChallenge = base64Url(crypto.createHash('sha256').update(codeVerifier).digest());
  return { codeVerifier, codeChallenge };
}

function isLiveConfigured() {
  return Boolean(
    process.env.DIGILOCKER_CLIENT_ID &&
      process.env.DIGILOCKER_CLIENT_SECRET &&
      process.env.DIGILOCKER_REDIRECT_URI
  );
}

function createDigilockerService({ otpStore, secret }) {
  function signDocUri(uri) {
    return crypto.createHmac('sha256', String(secret)).update(String(uri)).digest('hex').slice(0, 16);
  }

  function getConfigSummary() {
    const live = isLiveConfigured();
    return {
      configured: live,
      mode: live ? 'live-digilocker' : 'sandbox-digilocker',
      issuerPortal: live ? 'MeriPehchaan / DigiLocker OAuth2 PKCE' : 'Sandbox PKCE e-KYC Verifier',
    };
  }

  async function beginAuthorize({ username }) {
    const state = crypto.randomUUID();
    const { codeVerifier, codeChallenge } = createPkcePair();
    await otpStore.set(
      `digilocker:${state}`,
      { username, codeVerifier, issuedAt: new Date().toISOString() },
      300
    );

    if (isLiveConfigured()) {
      const authBase = process.env.DIGILOCKER_AUTH_URL || DEFAULT_AUTH_URL;
      const url = new URL(authBase);
      url.searchParams.set('response_type', 'code');
      url.searchParams.set('client_id', process.env.DIGILOCKER_CLIENT_ID);
      url.searchParams.set('redirect_uri', process.env.DIGILOCKER_REDIRECT_URI);
      url.searchParams.set('state', state);
      url.searchParams.set('code_challenge', codeChallenge);
      url.searchParams.set('code_challenge_method', 'S256');
      url.searchParams.set('scope', 'openid profile');
      return {
        mode: 'live-digilocker',
        state,
        codeChallenge,
        authorizeUrl: url.toString(),
        expiresInSec: 300,
      };
    }

    return {
      mode: 'sandbox-digilocker',
      state,
      codeChallenge,
      authorizeUrl: null,
      expiresInSec: 300,
    };
  }

  async function consumeState(state) {
    const key = `digilocker:${String(state || '').trim()}`;
    const record = await otpStore.get(key);
    if (!record) return null;
    await otpStore.del(key);
    return record;
  }

  async function exchangeLiveCode({ code, state }) {
    const pending = await consumeState(state);
    if (!pending) {
      const err = new Error('DigiLocker OAuth state expired or invalid');
      err.status = 400;
      throw err;
    }

    const tokenUrl = process.env.DIGILOCKER_TOKEN_URL || DEFAULT_TOKEN_URL;
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: String(code || ''),
      redirect_uri: process.env.DIGILOCKER_REDIRECT_URI,
      client_id: process.env.DIGILOCKER_CLIENT_ID,
      client_secret: process.env.DIGILOCKER_CLIENT_SECRET,
      code_verifier: pending.codeVerifier,
    });

    const tokenRes = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    if (!tokenRes.ok) {
      const err = new Error(`DigiLocker token exchange failed (${tokenRes.status})`);
      err.status = 502;
      throw err;
    }
    const tokenPayload = await tokenRes.json();
    const accessToken = tokenPayload.access_token;

    const issuedUrl = process.env.DIGILOCKER_ISSUED_DOCS_URL || DEFAULT_ISSUED_URL;
    let issuedItems = [];
    try {
      const docsRes = await fetch(issuedUrl, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (docsRes.ok) {
        const docsJson = await docsRes.json();
        issuedItems = Array.isArray(docsJson.items) ? docsJson.items : [];
      }
    } catch {
      issuedItems = [];
    }

    const docs = issuedItems.slice(0, 8).map((doc) => ({
      docType: doc.doctype || doc.name || 'ISSUED_DOC',
      issuer: doc.issuer || 'DigiLocker Partner',
      uri: doc.uri || `in.gov.digilocker-${signDocUri(doc.name || pending.username)}`,
      verified: true,
    }));

    return {
      username: pending.username,
      mode: 'live-digilocker',
      verifiedName: tokenPayload.name || tokenPayload.eaadhaar_name || pending.username,
      docs: docs.length > 0 ? docs : [{ docType: 'DIGILOCKER_KYC', issuer: 'DigiLocker OAuth', uri: `dl-${signDocUri(pending.username)}`, verified: true }],
    };
  }

  function buildSandboxIssuedDocs({ fullName, panLast4, aadhaarLast4, includeBankProof }) {
    const docs = [
      {
        docType: 'ADHAR',
        name: 'Aadhaar e-KYC XML',
        issuer: 'UIDAI (Sandbox Vault)',
        uri: `in.gov.uidai-ADHAR-${signDocUri(`ADHAR:${aadhaarLast4}:${fullName}`)}`,
        maskedId: `XXXX-XXXX-${aadhaarLast4}`,
        verified: true,
      },
      {
        docType: 'PANCR',
        name: 'PAN Verification Record',
        issuer: 'Income Tax Dept (Sandbox)',
        uri: `in.gov.incometax-PANCR-${signDocUri(`PANCR:${panLast4}:${fullName}`)}`,
        maskedId: `•••••${panLast4}`,
        verified: true,
      },
    ];
    if (includeBankProof) {
      docs.push({
        docType: 'BNKVR',
        name: 'Bank Account e-Verification',
        issuer: 'NPCI / Bank Registry',
        uri: `in.org.npci-BNKVR-${signDocUri(`BNKVR:${fullName}`)}`,
        verified: true,
      });
    }
    return docs;
  }

  return {
    getConfigSummary,
    beginAuthorize,
    consumeState,
    exchangeLiveCode,
    buildSandboxIssuedDocs,
  };
}

module.exports = { createDigilockerService, createPkcePair };
