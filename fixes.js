const fixes = {
  AADHAAR: 'Mail se Aadhaar hatao, document secure vault mein rakho',
  PAN: 'PAN wali mail hatao ya mask karke bhejo',
  CARD: 'Card number turant delete karo, PCI-DSS tokenization use karo',
  PHONE: 'Customer mobile number shared mail thread se hatao aur CRM mein move karo',
  IFSC: 'Bank IFSC aur account details unencrypted email se purge karo',
  PASSWORD: 'Password turant badlo, phir mail delete karo',
  API_SECRET: 'API key/token turant revoke aur rotate karo, phir mail delete karo',
};

module.exports = (findings) =>
  [...new Set(findings.map((f) => f.type))]
    .filter((type) => fixes[type])
    .map((type) => ({ type, action: fixes[type] }));
