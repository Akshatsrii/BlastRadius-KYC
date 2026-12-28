// Use: node ocr.js <image>  OR  require('./ocr').scanImageBuffer(buffer)
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createWorker } = require('tesseract.js');
const sharp = require('sharp');
const { scan } = require('./scanner');

let workerPromise = null;
let ocrQueue = Promise.resolve();

async function getWorker() {
  if (!workerPromise) {
    const cachePath = fs.existsSync(path.join(__dirname, 'eng.traineddata')) ? __dirname : os.tmpdir();
    workerPromise = createWorker('eng', 1, { cachePath }).catch((err) => {
      workerPromise = null;
      throw err;
    });
  }
  return workerPromise;
}

async function closeWorker() {
  if (!workerPromise) return;
  try {
    const worker = await workerPromise;
    await worker.terminate();
  } finally {
    workerPromise = null;
  }
}

function normalizeOcrBlocks(text) {
  // Repair common OCR digit/letter confusions inside 4-4-4 numeric-looking blocks only
  return String(text || '').replace(/\b([0-9OIlSB]{4}[\s.-]?[0-9OIlSB]{4}[\s.-]?[0-9OIlSB]{4})\b/g, (block) => {
    const digitsCount = (block.match(/\d/g) || []).length;
    if (digitsCount < 8) return block;
    return block
      .replace(/O/g, '0')
      .replace(/[Il]/g, '1')
      .replace(/S/g, '5')
      .replace(/B/g, '8');
  });
}

function extractOcrFindings(rawText) {
  const text = String(rawText || '');
  const repaired = normalizeOcrBlocks(text);

  const byType = new Map();
  for (const item of [...scan([text]), ...scan([repaired])]) {
    if (!byType.has(item.type)) byType.set(item.type, item);
  }

  // Masked UIDAI e-Aadhaar (e.g. XXXX XXXX 1234) — count as zero-PII masked KYC finding
  if (!byType.has('AADHAAR') && /\b(?:[xX]{4}|\*{4})[\s.-]?(?:[xX]{4}|\*{4})[\s.-]?\d{4}\b/.test(text)) {
    byType.set('AADHAAR_MASKED', {
      type: 'AADHAAR_MASKED',
      weight: 4,
      severity: 'medium',
      category: 'kyc_masked',
    });
  }

  // Synthetic or blurred 12-digit Aadhaar on an explicit KYC card context
  const hasKycHeader = /\b(?:government\s+of\s+india|uidai|aadhaar|unique\s+identification|income\s+tax|permanent\s+account)\b/i.test(text);
  if (hasKycHeader && !byType.has('AADHAAR') && /\b[2-9]\d{3}[\s.-]?\d{4}[\s.-]?\d{4}\b/.test(repaired)) {
    byType.set('AADHAAR_UNVERIFIED', {
      type: 'AADHAAR_UNVERIFIED',
      weight: 8,
      severity: 'high',
      category: 'kyc_candidate',
    });
  }

  // Aadhaar Virtual ID (16-digit VID on KYC card)
  if (/\b(?:vid|virtual\s*id)\b[^\n\d]{0,10}\d{4}[\s.-]?\d{4}[\s.-]?\d{4}[\s.-]?\d{4}\b/i.test(text)) {
    byType.set('AADHAAR_VID', {
      type: 'AADHAAR_VID',
      weight: 5,
      severity: 'medium',
      category: 'kyc_vid',
    });
  }

  // DOB / Year of Birth exposed on scanned KYC document (handles Hindi/English prefixes like जन्म तिथि/DOB)
  if (/\b(?:dob|d\.o\.b|date\s*of\s*birth|birth|yob)\b[^\n\d]{0,14}(?:\d{2}[\/\-.]\d{2}[\/\-.]\d{4}|\d{4})\b/i.test(text)) {
    byType.set('DOB', {
      type: 'DOB',
      weight: 2,
      severity: 'low',
      category: 'kyc_pii',
    });
  }

  return [...byType.values()];
}

async function preprocessImage(input, highContrast = false) {
  let pipeline = sharp(input)
    .rotate() // honor EXIF orientation
    .resize({ width: 1600, withoutEnlargement: false })
    .grayscale()
    .normalize();
  pipeline = highContrast ? pipeline.threshold(142) : pipeline.sharpen();
  return pipeline.toBuffer();
}

function runRecognizeSerialized(imageBuffer) {
  const task = ocrQueue.then(async () => {
    try {
      const worker = await getWorker();
      return await worker.recognize(imageBuffer);
    } catch (err) {
      await closeWorker().catch(() => {});
      throw err;
    }
  });
  ocrQueue = task.catch(() => {});
  return task;
}

/**
 * Preprocess an image buffer and scan extracted text for PII without persisting or returning raw text.
 * Runs a high-contrast binarized fallback pass if pass 1 detects no KYC patterns.
 * @param {Buffer|string} input
 * @returns {Promise<{ confidence: number, findings: Array<{ type: string, weight: number, severity?: string }> }>}
 */
async function scanImageBuffer(input) {
  const img1 = await preprocessImage(input, false);
  const res1 = await runRecognizeSerialized(img1);
  const findings1 = extractOcrFindings(res1.data.text);
  const conf1 = Math.round(res1.data.confidence || 0);

  if (findings1.length > 0 || conf1 >= 88) {
    return { confidence: conf1, findings: findings1 };
  }

  const img2 = await preprocessImage(input, true);
  const res2 = await runRecognizeSerialized(img2);
  const findings2 = extractOcrFindings(res2.data.text);
  const conf2 = Math.round(res2.data.confidence || 0);

  if (findings2.length > findings1.length || (findings2.length === findings1.length && conf2 > conf1)) {
    return { confidence: conf2, findings: findings2 };
  }
  return { confidence: conf1, findings: findings1 };
}

if (require.main === module) {
  (async () => {
    const file = process.argv[2];
    if (!file) return console.log('Use: node ocr.js <image>');

    const result = await scanImageBuffer(file);
    console.log('Confidence:', result.confidence);
    console.log('Findings:', result.findings.map((f) => f.type));
    await closeWorker();
  })().catch(async (err) => {
    console.error(err.message);
    await closeWorker().catch(() => {});
    process.exit(1);
  });
}

module.exports = { scanImageBuffer, extractOcrFindings, getWorker, closeWorker };
