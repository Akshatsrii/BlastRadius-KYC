const express = require('express');
const { validAadhaar } = require('../scanner');
const { encryptField, blindIndex } = require('../security/cryptoVault');
const {
  resolveIfscDetails,
  verifyBankAccount,
  classifyPanEntity,
} = require('../services/bankVerification');

const PAN_RE = /^[A-Z]{5}\d{4}[A-Z]$/;
const PHONE_RE = /^[6-9]\d{9}$/;

function createProfileRouter({
  allow,
  User,
  UserProfile,
  Scan,
  VaultToken,
  riskCache,
  presenceStore,
  vaultKey,
}) {
  const router = express.Router();

  router.get('/banking/ifsc/:code', allow('user', 'scanner', 'admin'), async (req, res) => {
    try {
      const info = await resolveIfscDetails(req.params.code);
      if (!info.ok) return res.status(400).json({ error: info.error });
      return res.json(info);
    } catch (err) {
      console.error('IFSC lookup error:', err.message);
      return res.status(500).json({ error: 'Failed to resolve IFSC details' });
    }
  });

  router.get('/profile/me', allow('user', 'scanner', 'admin'), async (req, res) => {
    try {
      if (presenceStore) {
        await presenceStore.touch(req.user.username, { role: req.user.role });
      }
      const [user, profile, latestScan] = await Promise.all([
        User.findOne({ username: req.user.username }),
        UserProfile ? UserProfile.findOne({ username: req.user.username }) : null,
        Scan ? Scan.findOne({ employeeId: req.user.username }).sort({ createdAt: -1 }).lean() : null,
      ]);

      return res.json({
        username: req.user.username,
        fullName: profile?.fullName || user?.fullName || req.user.username,
        email: user?.email || null,
        emailVerified: Boolean(user?.emailVerified),
        role: req.user.role,
        mfaEnabled: Boolean(user?.mfaEnabled),
        lastLoginAt: user?.lastLoginAt || null,
        profile: profile
          ? {
              accountLast4: profile.accountLast4,
              ifscMasked: profile.ifscMasked,
              bankName: profile.bankName || null,
              branchName: profile.branchName || null,
              bankingVerified: Boolean(profile.bankingVerified),
              pennyDropRef: profile.pennyDropRef || null,
              nameMatchScore: profile.nameMatchScore ?? null,
              panMasked: profile.panMasked,
              aadhaarMasked: profile.aadhaarMasked,
              phoneMasked: profile.phoneMasked,
              accountVerified: Boolean(profile.accountVerified),
              digilockerVerified: Boolean(profile.digilockerVerified),
              digilockerName: profile.digilockerName || null,
              digilockerDocs: Array.isArray(profile.digilockerDocs) ? profile.digilockerDocs : [],
              digilockerVerifiedAt: profile.digilockerVerifiedAt || null,
              kycStatus: profile.kycStatus,
              updatedAt: profile.updatedAt,
            }
          : null,
        latestScan: latestScan || null,
      });
    } catch (err) {
      console.error('Profile fetch error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/profile/verify', allow('user', 'scanner', 'admin'), async (req, res) => {
    try {
      const body = req.body || {};
      const existing = UserProfile ? await UserProfile.findOne({ username: req.user.username }) : null;

      const fullName = String(body.fullName || existing?.digilockerName || existing?.fullName || '').trim();
      const accountNumber = String(body.accountNumber || '').replace(/[\s-]/g, '');
      const ifscCode = String(body.ifscCode || '').replace(/\s/g, '').toUpperCase();
      const panNumber = String(body.panNumber || '').replace(/[\s-]/g, '').toUpperCase();
      const aadhaarNumber = String(body.aadhaarNumber || '').replace(/[\s.-]/g, '');
      const phoneRaw = String(body.phoneNumber || '').replace(/\D/g, '').slice(-10);

      if (fullName.length < 2 || fullName.length > 80) {
        return res.status(400).json({ error: 'Full name must be between 2 and 80 characters' });
      }
      if (phoneRaw && !PHONE_RE.test(phoneRaw)) {
        return res.status(400).json({ error: 'Invalid 10-digit Indian mobile number' });
      }

      const bankCheck = await verifyBankAccount({
        accountNumber,
        ifscCode,
        accountHolderName: fullName,
        digilockerName: existing?.digilockerName || '',
      });
      if (!bankCheck.ok) {
        return res.status(400).json({ error: bankCheck.error });
      }

      const hasPreverifiedDigi = Boolean(existing?.digilockerVerified && existing?.panMasked && existing?.aadhaarMasked);
      if (!hasPreverifiedDigi || panNumber) {
        if (!PAN_RE.test(panNumber)) {
          return res.status(400).json({ error: 'Invalid PAN format (expected 10-character ABCDE1234F)' });
        }
      }
      if (!hasPreverifiedDigi || aadhaarNumber) {
        if (!/^[2-9]\d{11}$/.test(aadhaarNumber) || !validAadhaar(aadhaarNumber)) {
          return res.status(400).json({ error: 'Invalid 12-digit Aadhaar number (Verhoeff checksum failed)' });
        }
      }

      const panMasked = panNumber ? `${panNumber.slice(0, 5)}••••${panNumber.slice(-1)}` : existing.panMasked;
      const aadhaarMasked = aadhaarNumber ? `XXXX-XXXX-${aadhaarNumber.slice(-4)}` : existing.aadhaarMasked;
      const phoneMasked = phoneRaw ? `+91-XXXXXX${phoneRaw.slice(-4)}` : existing?.phoneMasked || null;
      const panEntity = panNumber ? classifyPanEntity(panNumber) : null;

      const blindHashes = {
        ...(existing?.blindHashes || {}),
        account: blindIndex('BANK_ACCOUNT', bankCheck.accountNumber, vaultKey),
        ...(panNumber && { pan: blindIndex('PAN', panNumber, vaultKey) }),
        ...(aadhaarNumber && { aadhaar: blindIndex('AADHAAR', aadhaarNumber, vaultKey) }),
      };

      const kycDetailsEnc = encryptField(
        JSON.stringify({
          verifiedAt: new Date().toISOString(),
          accountLast4: bankCheck.accountLast4,
          ifscMasked: bankCheck.ifscMasked,
          bankName: bankCheck.bankName,
          pennyDropRef: bankCheck.pennyDropRef,
          nameMatchScore: bankCheck.nameMatchScore,
          ...(panEntity && { panEntity: panEntity.entityType }),
        }),
        vaultKey
      );

      if (VaultToken && typeof VaultToken.bulkWrite === 'function') {
        const tokenOps = [
          { type: 'BANK_ACCOUNT', hash: blindHashes.account },
          ...(panNumber ? [{ type: 'PAN', hash: blindHashes.pan }] : []),
          ...(aadhaarNumber ? [{ type: 'AADHAAR', hash: blindHashes.aadhaar }] : []),
        ].map((item) => ({
          updateOne: {
            filter: { employeeId: req.user.username, blindHash: item.hash },
            update: {
              $set: {
                type: item.type,
                metaEnc: encryptField(JSON.stringify({ source: 'banking-kyc-vault', bank: bankCheck.bankName }), vaultKey),
              },
            },
            upsert: true,
          },
        }));
        await VaultToken.bulkWrite(tokenOps);
      }

      const nameFlagged = Boolean(existing?.digilockerName && bankCheck.nameMatchScore < 60);
      const kycStatus = nameFlagged ? 'flagged' : 'verified';

      await User.updateOne({ username: req.user.username }, { fullName });

      const profilePayload = {
        ...(existing || {}),
        username: req.user.username,
        fullName,
        accountLast4: bankCheck.accountLast4,
        ifscMasked: bankCheck.ifscMasked,
        bankName: bankCheck.bankName,
        branchName: bankCheck.branchName,
        bankingVerified: true,
        pennyDropRef: bankCheck.pennyDropRef,
        nameMatchScore: bankCheck.nameMatchScore,
        panMasked,
        aadhaarMasked,
        phoneMasked,
        accountVerified: true,
        digilockerVerified: Boolean(existing?.digilockerVerified),
        digilockerName: existing?.digilockerName || null,
        digilockerDocs: Array.isArray(existing?.digilockerDocs) ? existing.digilockerDocs : [],
        digilockerVerifiedAt: existing?.digilockerVerifiedAt || null,
        kycStatus,
        kycDetailsEnc,
        blindHashes,
      };

      let savedProfile = profilePayload;
      if (UserProfile) {
        if (typeof UserProfile.upsert === 'function') {
          savedProfile = await UserProfile.upsert(profilePayload);
        } else if (typeof UserProfile.findOneAndUpdate === 'function') {
          savedProfile = await UserProfile.findOneAndUpdate(
            { username: req.user.username },
            profilePayload,
            { upsert: true, returnDocument: 'after' }
          );
        }
      }

      if (presenceStore) {
        await presenceStore.touch(req.user.username, {
          role: req.user.role,
          kycStatus,
          bankingVerified: true,
        });
      }
      if (riskCache) {
        riskCache.invalidatePrefix('risk:');
        riskCache.invalidatePrefix('admin:');
      }

      return res.json({
        ok: true,
        mode: bankCheck.mode,
        ifscSource: bankCheck.ifscSource,
        rails: bankCheck.rails,
        kycStatus,
        accountVerified: true,
        bankingVerified: true,
        profile: {
          username: req.user.username,
          fullName: savedProfile?.fullName || fullName,
          accountLast4: bankCheck.accountLast4,
          ifscMasked: bankCheck.ifscMasked,
          bankName: bankCheck.bankName,
          branchName: bankCheck.branchName,
          bankingVerified: true,
          pennyDropRef: bankCheck.pennyDropRef,
          nameMatchScore: bankCheck.nameMatchScore,
          panMasked,
          aadhaarMasked,
          phoneMasked,
          accountVerified: true,
          digilockerVerified: Boolean(savedProfile?.digilockerVerified),
          digilockerName: savedProfile?.digilockerName || null,
          digilockerDocs: Array.isArray(savedProfile?.digilockerDocs) ? savedProfile.digilockerDocs : [],
          kycStatus,
        },
      });
    } catch (err) {
      console.error('Profile verify error:', err.message);
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return router;
}

module.exports = { createProfileRouter };
