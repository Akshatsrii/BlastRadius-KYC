// Use: node ocr.js <image>
const { createWorker } = require('tesseract.js');
const sharp = require('sharp');
const { scan } = require('./scanner');

(async () => {
  const file = process.argv[2];
  if (!file) return console.log('Use: node ocr.js <image>');

  const worker = await createWorker('eng');
  try {
    const image = await sharp(file)
      .rotate() // honor EXIF orientation
      .resize({ width: 2000 }) // upscale small text
      .grayscale()
      .normalize() // stretch contrast
      .sharpen()
      .toBuffer();

    const { data } = await worker.recognize(image);
    const findings = scan([data.text]);
    console.log('Confidence:', Math.round(data.confidence));
    console.log('Findings:', findings.map((f) => f.type));
  } finally {
    await worker.terminate();
  }
})().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
