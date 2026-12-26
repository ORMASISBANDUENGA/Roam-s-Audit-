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

export interface AiProviderAdapter {
  readonly id: string;
  isConfigured(): boolean;
  complete(request: AiCompletionRequest): Promise<AiCompletionResponse>;
}

/**
 * Single active AI provider adapter.
 * Additional providers with automatic failover can be registered later
 * behind this same interface without modifying any agent or route.
 */
class GeminiProviderAdapter implements AiProviderAdapter {
  readonly id = 'primary-llm';

  isConfigured(): boolean {
    return Boolean(process.env.GEMINI_API_KEY?.trim());
  }

  private createClient(): GoogleGenAI | null {
    const apiKey = process.env.GEMINI_API_KEY?.trim();
    if (!apiKey) return null;
    return new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
  }

  async complete(request: AiCompletionRequest): Promise<AiCompletionResponse> {
    const client = this.createClient();
    if (!client) {
      throw new AiProviderUnavailableError(
        'Le service d’analyse IA n’est pas configuré sur le serveur.',
      );
    }

    const interaction = await client.interactions.create({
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

    const text = interaction.output_text?.trim();
    if (!text) {
      throw new Error('Réponse vide du fournisseur IA.');
    }

    return { text };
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
