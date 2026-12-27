import { GoogleGenAI } from '@google/genai';

export interface AiCompletionRequest {
  systemInstruction: string;
  input: string;
  jsonSchema?: Record<string, unknown>;
  thinkingLevel?: 'minimal' | 'low' | 'medium' | 'high';
}

export interface AiCompletionResponse {
  text: string;
}

export interface AiProviderStats {
  calls: number;
  failures: number;
  retries: number;
  lastLatencyMs: number | null;
}

export interface AiProviderAdapter {
  readonly id: string;
  isConfigured(): boolean;
  complete(request: AiCompletionRequest): Promise<AiCompletionResponse>;
  getStats(): AiProviderStats;
}

const DEFAULT_TIMEOUT_MS = Number(process.env.AI_TIMEOUT_MS) || 25000;
const MAX_RETRIES = 1;

function isTransientError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /\b(429|500|502|503|504|timeout|ETIMEDOUT|ECONNRESET|temporar)\b/i.test(msg);
}

/**
 * Single active AI provider adapter.
 * Additional providers with automatic failover can be registered later
 * behind this same interface without modifying any agent or route.
 */
class GeminiProviderAdapter implements AiProviderAdapter {
  readonly id = 'primary-llm';
  private stats: AiProviderStats = {
    calls: 0,
    failures: 0,
    retries: 0,
    lastLatencyMs: null,
  };

  isConfigured(): boolean {
    return Boolean(process.env.GEMINI_API_KEY?.trim());
  }

  getStats(): AiProviderStats {
    return { ...this.stats };
  }

  private createClient(): GoogleGenAI | null {
    const apiKey = process.env.GEMINI_API_KEY?.trim();
    if (!apiKey) return null;
    return new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
  }

  private async runWithTimeout(
    client: GoogleGenAI,
    request: AiCompletionRequest,
  ): Promise<AiCompletionResponse> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error('Délai dépassé lors de l’appel au fournisseur IA (timeout).'));
        }, DEFAULT_TIMEOUT_MS);
      });

      const callPromise = client.interactions.create({
        model: 'gemini-helium',
        store: false,
        system_instruction: request.systemInstruction,
        input: request.input,
        ...(request.jsonSchema
          ? {
              response_format: {
                type: 'text' as const,
                mime_type: 'application/json' as const,
                schema: request.jsonSchema,
              },
            }
          : {}),
        generation_config: {
          thinking_level: request.thinkingLevel ?? 'low',
        },
      });

      const interaction = await Promise.race([callPromise, timeoutPromise]);
      const text = interaction.output_text?.trim();
      if (!text) {
        throw new Error('Réponse vide du fournisseur IA.');
      }
      return { text };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async complete(request: AiCompletionRequest): Promise<AiCompletionResponse> {
    const client = this.createClient();
    if (!client) {
      throw new AiProviderUnavailableError(
        'Le service d’analyse IA n’est pas configuré sur le serveur.',
      );
    }

    const t0 = Date.now();
    this.stats.calls += 1;

    let lastErr: unknown;
    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      try {
        const res = await this.runWithTimeout(client, request);
        this.stats.lastLatencyMs = Date.now() - t0;
        return res;
      } catch (err) {
        lastErr = err;
        if (attempt < MAX_RETRIES && isTransientError(err)) {
          this.stats.retries += 1;
          await new Promise((resolve) => setTimeout(resolve, 450 * (attempt + 1)));
          continue;
        }
        break;
      }
    }

    this.stats.failures += 1;
    this.stats.lastLatencyMs = Date.now() - t0;
    throw lastErr instanceof Error ? lastErr : new Error('Erreur du fournisseur IA.');
  }
}

export class AiProviderUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AiProviderUnavailableError';
  }
}

// Single registered provider for now (extensible to a failover chain later)
const activeProvider: AiProviderAdapter = new GeminiProviderAdapter();

export function getAiProvider(): AiProviderAdapter {
  return activeProvider;
}
