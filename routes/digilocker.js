const express = require('express');
const { validAadhaar } = require('../scanner');
const { encryptField, blindIndex } = require('../security/cryptoVault');
const { computeNameMatchScore, classifyPanEntity } = require('../services/bankVerification');

const PAN_RE = /^[A-Z]{5}\d{4}[A-Z]$/;

function createDigilockerRouter({
  allow,
  digilockerService,
  User,
  UserProfile,
  VaultToken,
  riskCache,
  presenceStore,
  vaultKey,
}) {
  const router = express.Router();

  router.get('/digilocker/status', allow('user', 'scanner', 'admin'), async (req, res) => {
    try {
      const profile = UserProfile ? await UserProfile.findOne({ username: req.user.username }) : null;
      return res.json({
        ...digilockerService.getConfigSummary(),
        digilockerVerified: Boolean(profile?.digilockerVerified),
        digilockerName: profile?.digilockerName || null,
        digilockerDocs: Array.isArray(profile?.digilockerDocs) ? profile.digilockerDocs : [],
        digilockerVerifiedAt: profile?.digilockerVerifiedAt || null,
      });
    } catch (err) {
      console.error('DigiLocker status error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/digilocker/authorize', allow('user', 'scanner', 'admin'), async (req, res) => {
    try {
      const session = await digilockerService.beginAuthorize({ username: req.user.username });
      return res.json(session);
    } catch (err) {
      console.error('DigiLocker authorize error:', err.message);
      return res.status(500).json({ error: 'Failed to initialize DigiLocker PKCE session' });
    }
  });

  router.get('/digilocker/callback', async (req, res) => {
    try {
      const { code, state, error: oauthErr } = req.query || {};
      if (oauthErr) {
        return res.status(400).send(`DigiLocker authorization declined: ${String(oauthErr)}`);
      }
      if (!code || !state) {
        return res.status(400).send('Missing DigiLocker OAuth code or state');
      }

      const result = await digilockerService.exchangeLiveCode({ code, state });
      const existing = UserProfile ? await UserProfile.findOne({ username: result.username }) : null;
      const verifiedName = result.verifiedName || existing?.fullName || result.username;
      const nameMatchScore = existing?.accountVerified
        ? computeNameMatchScore(existing.fullName || result.username, verifiedName)
        : existing?.nameMatchScore ?? null;
      const kycStatus = existing?.bankingVerified
        ? nameMatchScore !== null && nameMatchScore < 60
          ? 'flagged'
          : 'verified'
        : 'partial';

      const payload = {
        ...(existing || {}),
        username: result.username,
        fullName: verifiedName,
        digilockerVerified: true,
        digilockerName: verifiedName,
        digilockerDocs: result.docs,
        digilockerVerifiedAt: new Date(),
        nameMatchScore,
        kycStatus,
      };

      if (UserProfile) {
        if (typeof UserProfile.upsert === 'function') await UserProfile.upsert(payload);
        else if (typeof UserProfile.findOneAndUpdate === 'function') {
          await UserProfile.findOneAndUpdate({ username: result.username }, payload, { upsert: true });
        }
      }
      await User.updateOne({ username: result.username }, { fullName: verifiedName });
      req.user = { username: result.username, role: 'user' };

      if (riskCache) {
        riskCache.invalidatePrefix('risk:');
        riskCache.invalidatePrefix('admin:');
      }
      return res.redirect('/?digilocker=verified');
    } catch (err) {
      console.error('DigiLocker callback error:', err.message);
      return res.status(err.status || 500).send('DigiLocker verification callback failed');
    }
  });

  router.post('/digilocker/sandbox-verify', allow('user', 'scanner', 'admin'), async (req, res) => {
    try {
      const { state, fullName, panNumber, aadhaarNumber } = req.body || {};
      const stateRecord = await digilockerService.consumeState(state);
      if (!stateRecord || stateRecord.username !== req.user.username) {
        return res.status(400).json({ error: 'DigiLocker PKCE consent session expired or invalid' });
      }

      const cleanName = String(fullName || '').trim();
      const cleanPan = String(panNumber || '').replace(/[\s-]/g, '').toUpperCase();
      const cleanAadhaar = String(aadhaarNumber || '').replace(/[\s.-]/g, '');

      if (cleanName.length < 2 || cleanName.length > 80) {
        return res.status(400).json({ error: 'Full legal name must be between 2 and 80 characters' });
      }
      if (!PAN_RE.test(cleanPan)) {
        return res.status(400).json({ error: 'Invalid PAN format for DigiLocker pull (expected ABCDE1234F)' });
      }
      if (!/^[2-9]\d{11}$/.test(cleanAadhaar) || !validAadhaar(cleanAadhaar)) {
        return res.status(400).json({ error: 'Invalid 12-digit Aadhaar number (Verhoeff checksum failed)' });
      }

      const panEntity = classifyPanEntity(cleanPan);
      const panMasked = `${cleanPan.slice(0, 5)}••••${cleanPan.slice(-1)}`;
      const aadhaarMasked = `XXXX-XXXX-${cleanAadhaar.slice(-4)}`;
      const existing = UserProfile ? await UserProfile.findOne({ username: req.user.username }) : null;

      const docs = digilockerService.buildSandboxIssuedDocs({
        fullName: cleanName,
        panLast4: cleanPan.slice(-4),
        aadhaarLast4: cleanAadhaar.slice(-4),
        includeBankProof: Boolean(existing?.bankingVerified),
      });

      const blindHashes = {
        ...(existing?.blindHashes || {}),
        pan: blindIndex('PAN', cleanPan, vaultKey),
        aadhaar: blindIndex('AADHAAR', cleanAadhaar, vaultKey),
      };

      if (VaultToken && typeof VaultToken.bulkWrite === 'function') {
        const tokenOps = [
          { type: 'PAN', hash: blindHashes.pan },
          { type: 'AADHAAR', hash: blindHashes.aadhaar },
        ].map((item) => ({
          updateOne: {
            filter: { employeeId: req.user.username, blindHash: item.hash },
            update: {
              $set: {
                type: item.type,
                metaEnc: encryptField(JSON.stringify({ source: 'digilocker-kyc' }), vaultKey),
              },
            },
            upsert: true,
          },
        }));
        await VaultToken.bulkWrite(tokenOps);
      }

      const nameMatchScore = existing?.bankingVerified
        ? computeNameMatchScore(existing.fullName || cleanName, cleanName)
        : existing?.nameMatchScore ?? 100;

      const kycStatus = existing?.bankingVerified
        ? nameMatchScore < 60
          ? 'flagged'
          : 'verified'
        : 'partial';

      const kycDetailsEnc = encryptField(
        JSON.stringify({
          digilockerVerifiedAt: new Date().toISOString(),
          panEntity: panEntity.entityType,
          panLast4: cleanPan.slice(-4),
          aadhaarLast4: cleanAadhaar.slice(-4),
        }),
        vaultKey
      );

      const updateDoc = {
        ...(existing || {}),
        username: req.user.username,
        fullName: cleanName,
        panMasked,
        aadhaarMasked,
        digilockerVerified: true,
        digilockerName: cleanName,
        digilockerDocs: docs,
        digilockerVerifiedAt: new Date(),
        nameMatchScore,
        kycStatus,
        kycDetailsEnc,
        blindHashes,
      };

      let saved = updateDoc;
      if (UserProfile) {
        if (typeof UserProfile.upsert === 'function') {
          saved = await UserProfile.upsert(updateDoc);
        } else if (typeof UserProfile.findOneAndUpdate === 'function') {
          saved = await UserProfile.findOneAndUpdate({ username: req.user.username }, updateDoc, {
            upsert: true,
            returnDocument: 'after',
          });
        }
      }
      await User.updateOne({ username: req.user.username }, { fullName: cleanName });

      if (presenceStore) {
        await presenceStore.touch(req.user.username, {
          role: req.user.role,
          digilockerVerified: true,
          kycStatus,
        });
      }
      if (riskCache) {
        riskCache.invalidatePrefix('risk:');
        riskCache.invalidatePrefix('admin:');
      }

      return res.json({
        ok: true,
        mode: 'sandbox-digilocker',
        panEntity,
        nameMatchScore,
        kycStatus,
        digilockerVerified: true,
        digilockerName: cleanName,
        digilockerDocs: docs,
        profile: {
          username: req.user.username,
          fullName: saved?.fullName || cleanName,
          panMasked,
          aadhaarMasked,
          digilockerVerified: true,
          digilockerName: cleanName,
          digilockerDocs: docs,
          bankingVerified: Boolean(saved?.bankingVerified),
          bankName: saved?.bankName || null,
          branchName: saved?.branchName || null,
          accountLast4: saved?.accountLast4 || null,
          ifscMasked: saved?.ifscMasked || null,
          pennyDropRef: saved?.pennyDropRef || null,
          nameMatchScore,
          kycStatus,
        },
      });
    } catch (err) {
      console.error('DigiLocker sandbox verify error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return router;
}

module.exports = { createDigilockerRouter };
