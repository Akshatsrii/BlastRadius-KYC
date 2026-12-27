const { assertNoRawPii } = require('./security/piiGuard');
const { resolveLlmClient } = require('./llmClient');

function getClient() {
  const resolved = resolveLlmClient();
  if (!resolved) {
    const err = new Error('Neither GEMINI_API_KEY nor ANTHROPIC_API_KEY is configured');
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

  const userPrompt = `Scan summary findings: ${JSON.stringify(counts)}.${policyContext} Draft a concise remediation reminder.`;
  assertNoRawPii(userPrompt, 'LLM reminder prompt');

  const msg = await client.messages.create({
    model: process.env.ANTHROPIC_MODEL || 'claude-sonnet-5-5',
    max_tokens: 400,
    system:
      'You are an enterprise banking security assistant drafting a concise, polite remediation notice for a verified user or employee. Use only the provided counts and policy citations without fabricating details or attributing blame.',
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
