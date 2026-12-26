const Anthropic = require('@anthropic-ai/sdk');

function isRealKey(val) {
  return typeof val === 'string' && val.trim().length > 0 && !val.includes('<paste-');
}

function toGeminiContents(messages = []) {
  const contents = [];
  for (const m of messages) {
    if (typeof m.content === 'string') {
      contents.push({
        role: m.role === 'assistant' ? 'model' : 'user',
        parts: [{ text: m.content }],
      });
      continue;
    }

    if (Array.isArray(m.content)) {
      const parts = [];
      for (const block of m.content) {
        if (block.type === 'text' && block.text) {
          parts.push({ text: block.text });
        } else if (block.type === 'tool_use') {
          parts.push({
            functionCall: { name: block.name, args: block.input || {} },
            ...(block.thoughtSignature && { thoughtSignature: block.thoughtSignature }),
          });
        } else if (block.type === 'tool_result') {
          let parsed;
          try {
            parsed = JSON.parse(block.content);
          } catch {
            parsed = { result: block.content };
          }
          parts.push({
            functionResponse: {
              name: block.name || 'tool_output',
              response:
                parsed && typeof parsed === 'object' && !Array.isArray(parsed)
                  ? parsed
                  : { result: parsed },
            },
          });
        }
      }
      if (parts.length > 0) {
        contents.push({
          role: m.role === 'assistant' ? 'model' : 'user',
          parts,
        });
      }
    }
  }
  return contents;
}

/**
 * Anthropic-compatible adapter backed by Google Gemini REST API (x-goog-api-key header).
 */
function createGeminiClient({
  apiKey = process.env.GEMINI_API_KEY,
  model = process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite',
  fetchImpl = fetch,
} = {}) {
  return {
    provider: 'gemini',
    messages: {
      create: async ({ system, tools, messages, max_tokens = 600 }) => {
        const cleanModel = String(model).replace(/^models\//, '');
        const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(cleanModel)}:generateContent`;

        const payload = {
          ...(system && { systemInstruction: { parts: [{ text: system }] } }),
          contents: toGeminiContents(messages),
          ...(Array.isArray(tools) &&
            tools.length > 0 && {
              tools: [
                {
                  functionDeclarations: tools.map((t) => ({
                    name: t.name,
                    description: t.description,
                    parameters: t.input_schema,
                  })),
                },
              ],
            }),
          generationConfig: { maxOutputTokens: max_tokens },
        };

        const res = await fetchImpl(url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-goog-api-key': apiKey,
          },
          body: JSON.stringify(payload),
        });

        const data = await res.json();
        if (!res.ok) {
          const err = new Error(data?.error?.message || `Gemini API error (${res.status})`);
          err.status = res.status >= 500 ? 502 : res.status;
          throw err;
        }

        const rawParts = data?.candidates?.[0]?.content?.parts || [];
        const content = [];
        let hasToolUse = false;

        rawParts.forEach((p, idx) => {
          if (p.thought) return;
          if (p.functionCall) {
            hasToolUse = true;
            content.push({
              type: 'tool_use',
              id: `gem_${Date.now()}_${idx}`,
              name: p.functionCall.name,
              input: p.functionCall.args || {},
              ...(p.thoughtSignature && { thoughtSignature: p.thoughtSignature }),
            });
          } else if (typeof p.text === 'string' && p.text.trim()) {
            content.push({ type: 'text', text: p.text });
          }
        });

        return {
          stop_reason: hasToolUse ? 'tool_use' : 'end_turn',
          content,
        };
      },
    },
  };
}

function resolveLlmClient(explicitClient = null) {
  if (explicitClient) {
    return { client: explicitClient, mode: 'anthropic-tool-loop' };
  }
  if (isRealKey(process.env.ANTHROPIC_API_KEY)) {
    return {
      client: new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY }),
      mode: 'anthropic-tool-loop',
    };
  }
  if (isRealKey(process.env.GEMINI_API_KEY)) {
    return {
      client: createGeminiClient({
        apiKey: process.env.GEMINI_API_KEY,
        model: process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite',
      }),
      mode: 'gemini-tool-loop',
    };
  }
  return null;
}

module.exports = { createGeminiClient, resolveLlmClient, isRealKey, toGeminiContents };
