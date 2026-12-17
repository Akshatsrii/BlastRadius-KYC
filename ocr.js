// Use: node ocr.js <image>  OR  require('./ocr').scanImageBuffer(buffer)
const { createWorker } = require('tesseract.js');
const sharp = require('sharp');
const { scan } = require('./scanner');

/**
 * Preprocess an image buffer and scan extracted text for PII without persisting or returning raw text.
 * @param {Buffer|string} input
 * @returns {Promise<{ confidence: number, findings: Array<{ type: string, weight: number }> }>}
 */
async function scanImageBuffer(input) {
  const image = await sharp(input)
    .rotate() // honor EXIF orientation
    .resize({ width: 2000 }) // upscale small text
    .grayscale()
    .normalize() // stretch contrast
    .sharpen()
    .toBuffer();

  const worker = await createWorker('eng');
  try {
    const { data } = await worker.recognize(image);
    const findings = scan([data.text]);
    return {
      confidence: Math.round(data.confidence),
      findings,
    };
  } finally {
    await worker.terminate();
  }
}

if (require.main === module) {
  (async () => {
    const file = process.argv[2];
    if (!file) return console.log('Use: node ocr.js <image>');

    const result = await scanImageBuffer(file);
    console.log('Confidence:', result.confidence);
    console.log('Findings:', result.findings.map((f) => f.type));
  })().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}

module.exports = { scanImageBuffer };
