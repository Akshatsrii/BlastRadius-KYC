const Anthropic = require('@anthropic-ai/sdk');

let defaultClient = null;

function getClient() {
  if (!process.env.ANTHROPIC_API_KEY) {
    const err = new Error('ANTHROPIC_API_KEY configured nahi hai');
    err.status = 503;
    throw err;
  }
  if (!defaultClient) {
    defaultClient = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });
  }
  return defaultClient;
}

// Only finding types and counts are sent to the LLM — never mail text or raw PII
async function draftReminder(findings, client = getClient()) {
  const counts = {};
  for (const f of findings) {
    counts[f.type] = (counts[f.type] || 0) + 1;
  }

  const msg = await client.messages.create({
    model: process.env.ANTHROPIC_MODEL || 'claude-sonnet-5-5',
    max_tokens: 400,
    system:
      'Tum bank ke security team ke liye employee ko bheja jaane wala chhota, vinamra reminder likhte ho. Sirf diye gaye counts use karo. Koi number ya detail khud mat banao. Blame mat karo.',
    messages: [
      {
        role: 'user',
        content: `Mailbox scan mein ye mila: ${JSON.stringify(counts)}. Reminder ka draft likho.`,
      },
    ],
  });

  return msg.content
    .filter((b) => b.type === 'text')
    .map((b) => b.text)
    .join('');
}

module.exports = draftReminder;
