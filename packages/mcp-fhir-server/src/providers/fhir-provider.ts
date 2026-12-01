import type { AxiosInstance } from 'axios';
import { createUpstreamClient } from './http-client.js';
import { assertSafeElements, assertSafeIfMatch, buildResourcePath } from './url-safety.js';
import { FhirResource, FhirBundle, FhirCapabilityStatement, FhirSearchParams } from '../types/fhir.js';

export class FhirProvider {
  private client: AxiosInstance;
  private baseUrl: string;

  constructor(baseUrl: string, bearerToken?: string) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.client = createUpstreamClient(this.baseUrl, bearerToken);
  }

  async getCapabilities(): Promise<FhirCapabilityStatement> {
    const response = await this.client.get('/metadata');
    return response.data;
  }

  async search(
    resourceType: string, 
    params: FhirSearchParams = {}, 
    elements?: string[], 
    count?: number, 
    sort?: string
  ): Promise<FhirBundle> {
    const path = buildResourcePath(resourceType);
    assertSafeElements(elements);
    const searchParams = new URLSearchParams();
    
    // Add search parameters
    Object.entries(params).forEach(([key, value]) => {
      if (Array.isArray(value)) {
        value.forEach(v => searchParams.append(key, v));
      } else {
        searchParams.append(key, value);
      }
    });

    // Add _elements for field selection
    if (elements && elements.length > 0) {
      searchParams.append('_elements', elements.join(','));
    }

    // Add _count for pagination
    if (count) {
      searchParams.append('_count', count.toString());
    }

    // Add _sort for ordering
    if (sort) {
      searchParams.append('_sort', sort);
    }

    // Add _summary=data for token efficiency when elements not specified
    if (!elements || elements.length === 0) {
      searchParams.append('_summary', 'data');
    }

    const response = await this.client.get(`${path}?${searchParams.toString()}`);
    return response.data;
  }

  async read(resourceType: string, id: string, elements?: string[]): Promise<FhirResource> {
    let url = buildResourcePath(resourceType, id);
    assertSafeElements(elements);

    if (elements && elements.length > 0) {
      const query = new URLSearchParams();
      query.append('_elements', elements.join(','));
      url += `?${query.toString()}`;
    }

    const response = await this.client.get(url);
    return response.data;
  }

  async create(resourceType: string, resource: FhirResource): Promise<FhirResource> {
    const response = await this.client.post(buildResourcePath(resourceType), resource);
    return response.data;
  }

  async update(resourceType: string, id: string, resource: FhirResource, versionId?: string): Promise<FhirResource> {
    const path = buildResourcePath(resourceType, id);
    const headers: Record<string, string> = {};
    if (versionId) {
      headers['If-Match'] = `W/"${assertSafeIfMatch(versionId)}"`;
    }

    const response = await this.client.put(path, resource, { headers });
    return response.data;
  }
}