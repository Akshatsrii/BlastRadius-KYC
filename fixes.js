const RULES = {
  AADHAAR: {
    action: 'Purge raw Aadhaar number from messages and relocate to encrypted KYC vault',
    severity: 'critical',
    slaHours: 12,
    dualControlRequired: true,
  },
  AADHAAR_UNVERIFIED: {
    action: 'Relocate unverified Aadhaar document scan into restricted KYC vault storage',
    severity: 'high',
    slaHours: 24,
    dualControlRequired: false,
  },
  AADHAAR_MASKED: {
    action: 'Restrict masked Aadhaar document sharing to authenticated KYC vault channels',
    severity: 'medium',
    slaHours: 48,
    dualControlRequired: false,
  },
  AADHAAR_VID: {
    action: 'Mask 16-digit Aadhaar Virtual ID in encrypted storage and purge from threads',
    severity: 'medium',
    slaHours: 48,
    dualControlRequired: false,
  },
  DOB: {
    action: 'Restrict exposed KYC Date of Birth records outside encrypted vault access',
    severity: 'medium',
    slaHours: 72,
    dualControlRequired: false,
  },
  PASSPORT: {
    action: 'Purge passport copy from mailbox and archive in encrypted KYC vault',
    severity: 'high',
    slaHours: 24,
    dualControlRequired: true,
  },
  PAN: {
    action: 'Remove unmasked PAN messages or redact to masked format before sharing',
    severity: 'high',
    slaHours: 24,
    dualControlRequired: false,
  },
  CARD: {
    action: 'Delete payment card number immediately and enforce PCI-DSS tokenization',
    severity: 'critical',
    slaHours: 4,
    dualControlRequired: true,
  },
  PHONE: {
    action: 'Remove customer mobile numbers from shared threads and store in CRM vault',
    severity: 'medium',
    slaHours: 72,
    dualControlRequired: false,
  },
  IFSC: {
    action: 'Purge unencrypted bank IFSC and branch routing metadata from email threads',
    severity: 'medium',
    slaHours: 72,
    dualControlRequired: false,
  },
  BANK_ACCOUNT: {
    action: 'Purge customer bank account number from threads and mask in core banking ledger',
    severity: 'high',
    slaHours: 24,
    dualControlRequired: false,
  },
  UPI_ID: {
    action: 'Remove customer UPI VPA handles from threads and retain masked settlement IDs',
    severity: 'medium',
    slaHours: 48,
    dualControlRequired: false,
  },
  PASSWORD: {
    action: 'Rotate exposed password immediately and purge the source message',
    severity: 'critical',
    slaHours: 4,
    dualControlRequired: true,
  },
  API_SECRET: {
    action: 'Revoke and rotate leaked API secret immediately and purge the message',
    severity: 'critical',
    slaHours: 2,
    dualControlRequired: true,
  },
};

module.exports = (findings) =>
  [...new Set((findings || []).map((f) => f.type))]
    .filter((type) => RULES[type])
    .map((type) => ({ type, ...RULES[type] }));
