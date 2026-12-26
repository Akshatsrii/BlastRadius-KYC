const { assertNoRawPii } = require('./security/piiGuard');
const { resolveLlmClient } = require('./llmClient');

function getClient() {
  const resolved = resolveLlmClient();
  if (!resolved) {
    const err = new Error('GEMINI_API_KEY ya ANTHROPIC_API_KEY configured nahi hai');
    err.status = 503;
    throw err;
  }
  return resolved.client;
}

// Only finding types, counts, and internal policy clauses go to the LLM — never mail text or raw PII
async function draftReminder(findings, client = getClient(), citations = []) {
  const counts = {};
  for (const f of findings) {
    counts[f.type] = (counts[f.type] || 0) + 1;
  }

  const policyContext =
    citations.length > 0
      ? ` Relevant policy references: ${citations
          .map((c) => `[${c.id}] ${c.title}: ${c.content}`)
          .join(' | ')}`
      : '';

  const userPrompt = `Mailbox scan mein ye mila: ${JSON.stringify(counts)}.${policyContext} Reminder ka draft likho.`;
  assertNoRawPii(userPrompt, 'LLM reminder prompt');

  const msg = await client.messages.create({
    model: process.env.ANTHROPIC_MODEL || 'claude-sonnet-5-5',
    max_tokens: 400,
    system:
      'Tum bank ke security team ke liye employee ko bheja jaane wala chhota, vinamra reminder likhte ho. Sirf diye gaye counts aur policy references use karo. Koi number ya detail khud mat banao. Blame mat karo.',
    messages: [
      {
        role: 'user',
        content: userPrompt,
      },
    ],
  });

  return msg.content
    .filter((b) => b.type === 'text')
    .map((b) => b.text)
    .join('');
}

module.exports = draftReminder;
