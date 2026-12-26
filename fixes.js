const RULES = {
  AADHAAR: {
    action: 'Mail se Aadhaar hatao, document secure vault mein rakho',
    severity: 'critical',
    slaHours: 12,
    dualControlRequired: true,
  },
  PASSPORT: {
    action: 'Passport copy mailbox se purge karo aur encrypted KYC vault mein store karo',
    severity: 'high',
    slaHours: 24,
    dualControlRequired: true,
  },
  PAN: {
    action: 'PAN wali mail hatao ya mask karke bhejo',
    severity: 'high',
    slaHours: 24,
    dualControlRequired: false,
  },
  CARD: {
    action: 'Card number turant delete karo, PCI-DSS tokenization use karo',
    severity: 'critical',
    slaHours: 4,
    dualControlRequired: true,
  },
  PHONE: {
    action: 'Customer mobile number shared mail thread se hatao aur CRM mein move karo',
    severity: 'medium',
    slaHours: 72,
    dualControlRequired: false,
  },
  IFSC: {
    action: 'Bank IFSC aur account details unencrypted email se purge karo',
    severity: 'medium',
    slaHours: 72,
    dualControlRequired: false,
  },
  BANK_ACCOUNT: {
    action: 'Customer bank account number email thread se hatao aur core CBS mein mask karo',
    severity: 'high',
    slaHours: 24,
    dualControlRequired: false,
  },
  UPI_ID: {
    action: 'Customer UPI VPA thread se hatao aur masked settlement record use karo',
    severity: 'medium',
    slaHours: 48,
    dualControlRequired: false,
  },
  PASSWORD: {
    action: 'Password turant badlo, phir mail delete karo',
    severity: 'critical',
    slaHours: 4,
    dualControlRequired: true,
  },
  API_SECRET: {
    action: 'API key/token turant revoke aur rotate karo, phir mail delete karo',
    severity: 'critical',
    slaHours: 2,
    dualControlRequired: true,
  },
};

module.exports = (findings) =>
  [...new Set((findings || []).map((f) => f.type))]
    .filter((type) => RULES[type])
    .map((type) => ({ type, ...RULES[type] }));
