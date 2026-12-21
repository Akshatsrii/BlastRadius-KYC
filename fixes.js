const fixes = {
  AADHAAR: 'Mail se Aadhaar hatao, document secure vault mein rakho',
  PAN: 'PAN wali mail hatao ya mask karke bhejo',
  PASSWORD: 'Password turant badlo, phir mail delete karo',
  API_SECRET: 'API key/token turant revoke aur rotate karo, phir mail delete karo',
};

module.exports = (findings) =>
  [...new Set(findings.map((f) => f.type))]
    .filter((type) => fixes[type])
    .map((type) => ({ type, action: fixes[type] }));
