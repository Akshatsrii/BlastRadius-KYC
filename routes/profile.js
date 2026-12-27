const express = require('express');
const { validAadhaar } = require('../scanner');
const { encryptField, blindIndex } = require('../security/cryptoVault');

const PAN_RE = /^[A-Z]{5}\d{4}[A-Z]$/;
const IFSC_RE = /^[A-Z]{4}0[A-Z0-9]{6}$/;
const ACCOUNT_RE = /^\d{9,18}$/;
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
              panMasked: profile.panMasked,
              aadhaarMasked: profile.aadhaarMasked,
              phoneMasked: profile.phoneMasked,
              accountVerified: Boolean(profile.accountVerified),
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
      const fullName = String(body.fullName || '').trim();
      const accountNumber = String(body.accountNumber || '').replace(/[\s-]/g, '');
      const ifscCode = String(body.ifscCode || '').replace(/\s/g, '').toUpperCase();
      const panNumber = String(body.panNumber || '').replace(/[\s-]/g, '').toUpperCase();
      const aadhaarNumber = String(body.aadhaarNumber || '').replace(/[\s.-]/g, '');
      const phoneRaw = String(body.phoneNumber || '').replace(/\D/g, '').slice(-10);

      if (fullName.length < 2 || fullName.length > 80) {
        return res.status(400).json({ error: 'Full name must be between 2 and 80 characters' });
      }
      if (!ACCOUNT_RE.test(accountNumber)) {
        return res.status(400).json({ error: 'Bank account number must be 9 to 18 digits' });
      }
      if (!IFSC_RE.test(ifscCode)) {
        return res.status(400).json({ error: 'Invalid IFSC code format (expected e.g. SBIN0001234)' });
      }
      if (!PAN_RE.test(panNumber)) {
        return res.status(400).json({ error: 'Invalid PAN format (expected 10-character ABCDE1234F)' });
      }
      if (!/^[2-9]\d{11}$/.test(aadhaarNumber) || !validAadhaar(aadhaarNumber)) {
        return res.status(400).json({ error: 'Invalid 12-digit Aadhaar number (Verhoeff checksum failed)' });
      }
      if (phoneRaw && !PHONE_RE.test(phoneRaw)) {
        return res.status(400).json({ error: 'Invalid 10-digit Indian mobile number' });
      }

      const accountLast4 = accountNumber.slice(-4);
      const ifscMasked = `${ifscCode.slice(0, 5)}••••${ifscCode.slice(-2)}`;
      const panMasked = `${panNumber.slice(0, 5)}••••${panNumber.slice(-1)}`;
      const aadhaarMasked = `XXXX-XXXX-${aadhaarNumber.slice(-4)}`;
      const phoneMasked = phoneRaw ? `+91-XXXXXX${phoneRaw.slice(-4)}` : null;

      const blindHashes = {
        account: blindIndex('BANK_ACCOUNT', accountNumber, vaultKey),
        pan: blindIndex('PAN', panNumber, vaultKey),
        aadhaar: blindIndex('AADHAAR', aadhaarNumber, vaultKey),
      };

      const kycDetailsEnc = encryptField(
        JSON.stringify({
          verifiedAt: new Date().toISOString(),
          accountLast4,
          ifscMasked,
          panLast4: panNumber.slice(-4),
          aadhaarLast4: aadhaarNumber.slice(-4),
        }),
        vaultKey
      );

      if (VaultToken && typeof VaultToken.bulkWrite === 'function') {
        const tokenOps = [
          { type: 'BANK_ACCOUNT', hash: blindHashes.account },
          { type: 'PAN', hash: blindHashes.pan },
          { type: 'AADHAAR', hash: blindHashes.aadhaar },
        ].map((item) => ({
          updateOne: {
            filter: { employeeId: req.user.username, blindHash: item.hash },
            update: {
              $set: {
                type: item.type,
                metaEnc: encryptField(JSON.stringify({ source: 'kyc-profile-vault' }), vaultKey),
              },
            },
            upsert: true,
          },
        }));
        await VaultToken.bulkWrite(tokenOps);
      }

      await User.updateOne({ username: req.user.username }, { fullName });

      let savedProfile = null;
      if (UserProfile) {
        if (typeof UserProfile.upsert === 'function') {
          savedProfile = await UserProfile.upsert({
            username: req.user.username,
            fullName,
            accountLast4,
            ifscMasked,
            panMasked,
            aadhaarMasked,
            phoneMasked,
            accountVerified: true,
            kycStatus: 'verified',
            kycDetailsEnc,
            blindHashes,
          });
        } else if (typeof UserProfile.findOneAndUpdate === 'function') {
          savedProfile = await UserProfile.findOneAndUpdate(
            { username: req.user.username },
            {
              username: req.user.username,
              fullName,
              accountLast4,
              ifscMasked,
              panMasked,
              aadhaarMasked,
              phoneMasked,
              accountVerified: true,
              kycStatus: 'verified',
              kycDetailsEnc,
              blindHashes,
            },
            { upsert: true, returnDocument: 'after' }
          );
        }
      }

      if (presenceStore) {
        await presenceStore.touch(req.user.username, { role: req.user.role, kycStatus: 'verified' });
      }
      if (riskCache) {
        riskCache.invalidatePrefix('risk:');
        riskCache.invalidatePrefix('admin:');
      }

      return res.json({
        ok: true,
        kycStatus: 'verified',
        accountVerified: true,
        profile: {
          username: req.user.username,
          fullName: savedProfile?.fullName || fullName,
          accountLast4,
          ifscMasked,
          panMasked,
          aadhaarMasked,
          phoneMasked,
          accountVerified: true,
          kycStatus: 'verified',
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
