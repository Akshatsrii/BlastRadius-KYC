/**
 * Banking Regulatory Compliance Posture Engine
 * Maps active PII/secret findings and remediation tasks to Indian & global banking frameworks:
 * - RBI KYC Master Direction
 * - DPDP Act 2023 (Section 8(5) Security Safeguards)
 * - PCI-DSS v4.0
 * - CERT-In 2022 Cyber Security Directions
 */

const CONTROL_MAP = {
  AADHAAR: {
    framework: 'UIDAI / DPDP Act 2023',
    controlId: 'DPDP-SEC-8(5)',
    title: 'Aadhaar Vault Isolation & Masking',
    penaltyWeight: 18,
  },
  PASSPORT: {
    framework: 'RBI KYC Master Direction',
    controlId: 'RBI-KYC-MD-16',
    title: 'Official KYC Document Encryption',
    penaltyWeight: 14,
  },
  PAN: {
    framework: 'RBI KYC / DPDP Act 2023',
    controlId: 'RBI-KYC-PAN-02',
    title: 'Tax Identifier Redaction',
    penaltyWeight: 10,
  },
  CARD: {
    framework: 'PCI-DSS v4.0',
    controlId: 'PCI-REQ-3.5',
    title: 'Primary Account Number Tokenization',
    penaltyWeight: 20,
  },
  PASSWORD: {
    framework: 'CERT-In 2022 / RBI Cyber',
    controlId: 'CERTIN-CRED-03',
    title: 'Credential Exposure & Rotation',
    penaltyWeight: 22,
  },
  API_SECRET: {
    framework: 'CERT-In 2022 / Zero-Trust',
    controlId: 'CERTIN-KEY-09',
    title: 'API Key & Cloud Secret Revocation',
    penaltyWeight: 20,
  },
  UPI_ID: {
    framework: 'NPCI UPI / PCI-DSS',
    controlId: 'NPCI-UPI-PII',
    title: 'Payment VPA Thread Isolation',
    penaltyWeight: 6,
  },
  PHONE: {
    framework: 'DPDP Act 2023',
    controlId: 'DPDP-CONTACT-10',
    title: 'Customer Contact Minimization',
    penaltyWeight: 5,
  },
  IFSC: {
    framework: 'RBI Cyber Resilience',
    controlId: 'RBI-RTGS-ROUTING',
    title: 'Routing Metadata Hygiene',
    penaltyWeight: 4,
  },
  BANK_ACCOUNT: {
    framework: 'RBI KYC Master Direction',
    controlId: 'RBI-ACCT-MASK',
    title: 'Customer Bank Account Masking',
    penaltyWeight: 9,
  },
};

function computeCompliancePosture({ latestScans = [], tasks = [], chainIntact = true, now = Date.now() } = {}) {
  const exposureCounts = {};
  let affectedEmployees = 0;

  for (const emp of latestScans) {
    const findings = emp.findings || [];
    if (findings.length > 0) affectedEmployees += 1;
    for (const f of findings) {
      exposureCounts[f.type] = (exposureCounts[f.type] || 0) + 1;
    }
  }

  let penalty = 0;
  const frameworkFindings = [];
  for (const [type, count] of Object.entries(exposureCounts)) {
    const meta = CONTROL_MAP[type];
    if (!meta) continue;
    const typePenalty = Math.min(meta.penaltyWeight * (1 + Math.log2(count)), 30);
    penalty += typePenalty;
    frameworkFindings.push({
      type,
      count,
      ...meta,
      status: 'non_compliant',
    });
  }

  let overdueTasks = 0;
  let pendingTasks = 0;
  let verifiedTasks = 0;
  for (const t of tasks) {
    if (t.status === 'pending' || t.status === 'approved') {
      pendingTasks += 1;
      if (t.slaDueAt && new Date(t.slaDueAt).getTime() < now) {
        overdueTasks += 1;
      }
    } else if (t.status === 'verified') {
      verifiedTasks += 1;
    }
  }

  penalty += Math.min(overdueTasks * 8, 24);
  if (!chainIntact) penalty += 25;

  const score = Math.max(0, Math.min(100, Math.round(100 - penalty)));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : 'D';

  const frameworks = ['UIDAI / DPDP Act 2023', 'RBI KYC Master Direction', 'PCI-DSS v4.0', 'CERT-In 2022'].map(
    (name) => {
      const violated = frameworkFindings.filter((f) => f.framework.includes(name.split(' ')[0]));
      return {
        framework: name,
        status: violated.length === 0 && chainIntact ? 'compliant' : 'action_required',
        openControls: violated.length,
        findings: violated.map((v) => `${v.type} (${v.count})`),
      };
    }
  );

  return {
    score,
    grade,
    chainIntact,
    totalEmployees: latestScans.length,
    affectedEmployees,
    pendingTasks,
    overdueTasks,
    verifiedTasks,
    frameworks,
    violations: frameworkFindings.sort((a, b) => b.penaltyWeight - a.penaltyWeight),
  };
}

module.exports = { computeCompliancePosture, CONTROL_MAP };
