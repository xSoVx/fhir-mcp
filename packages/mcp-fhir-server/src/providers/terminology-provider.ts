import type { AxiosInstance } from 'axios';
import { createUpstreamClient } from './http-client.js';
import { buildResourcePath } from './url-safety.js';
import { TerminologyExpansion, TerminologyLookup, TerminologyTranslate } from '../types/fhir.js';

export class TerminologyProvider {
  private client: AxiosInstance;
  private baseUrl: string;

  constructor(baseUrl: string, bearerToken?: string) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.client = createUpstreamClient(this.baseUrl, bearerToken);
  }

  async expand(
    url?: string,
    id?: string,
    filter?: string,
    count?: number,
    offset?: number
  ): Promise<TerminologyExpansion> {
    const params = new URLSearchParams();
    
    if (url) params.append('url', url);
    if (id) params.append('identifier', id);
    if (filter) params.append('filter', filter);
    if (count) params.append('count', count.toString());
    if (offset) params.append('offset', offset.toString());

    const response = await this.client.get(`${buildResourcePath('ValueSet')}/$expand?${params.toString()}`);
    return response.data;
  }

  async lookup(system: string, code: string): Promise<TerminologyLookup> {
    const params = new URLSearchParams();
    params.append('system', system);
    params.append('code', code);

    const response = await this.client.get(`${buildResourcePath('CodeSystem')}/$lookup?${params.toString()}`);
    
    // Extract relevant information from Parameters resource
    const parameters = response.data;
    const result: TerminologyLookup = {};

    if (parameters.parameter) {
      for (const param of parameters.parameter) {
        switch (param.name) {
          case 'display':
            result.display = param.valueString;
            break;
          case 'property':
            if (!result.properties) result.properties = {};
            if (param.part) {
              const code = param.part.find((p: Record<string, unknown>) => p.name === 'code')?.valueCode;
              const valuePart = param.part.find((p: Record<string, unknown>) => p.name === 'value');
              // Select value[x] by key presence so false and 0 survive.
              let value: string | number | boolean | undefined;
              if (valuePart) {
                if ('valueString' in valuePart) value = valuePart.valueString;
                else if ('valueBoolean' in valuePart) value = valuePart.valueBoolean;
                else if ('valueInteger' in valuePart) value = valuePart.valueInteger;
              }
              if (code && value !== undefined) {
                result.properties[code] = value;
              }
            }
            break;
        }
      }
      result.valid = true;
    }

    return result;
  }

  async translate(
    code: string,
    system: string,
    targetSystem?: string,
    conceptMapUrlOrId?: string
  ): Promise<TerminologyTranslate> {
    const params = new URLSearchParams();
    params.append('code', code);
    params.append('system', system);
    if (targetSystem) params.append('targetSystem', targetSystem);
    if (conceptMapUrlOrId) params.append('url', conceptMapUrlOrId);

    const response = await this.client.get(`${buildResourcePath('ConceptMap')}/$translate?${params.toString()}`);
    
    // Extract result from Parameters resource
    const parameters = response.data;
    const result: TerminologyTranslate = { result: false };

    if (parameters.parameter) {
      for (const param of parameters.parameter) {
        if (param.name === 'result' && param.valueBoolean) {
          result.result = param.valueBoolean;
        } else if (param.name === 'match' && param.part) {
          const match: { code?: string; system?: string; display?: string } = {};
          for (const part of param.part) {
            switch (part.name) {
              case 'code':
                match.code = part.valueCode;
                break;
              case 'system':
                match.system = part.valueUri;
                break;
              case 'display':
                match.display = part.valueString;
                break;
            }
          }
          if (match.code && match.system) {
            result.match = match as { code: string; system: string; display?: string };
          }
        }
      }
    }

    return result;
  }
}