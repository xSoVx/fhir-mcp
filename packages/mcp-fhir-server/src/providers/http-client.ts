import axios, { AxiosInstance, isAxiosError } from 'axios';

/** Hard cap for upstream response and request bodies (5 MiB). */
export const MAX_UPSTREAM_BODY_BYTES = 5 * 1024 * 1024;
export const UPSTREAM_TIMEOUT_MS = 30_000;

export type UpstreamErrorClass =
  | 'UpstreamHttpError'
  | 'UpstreamRedirectError'
  | 'UpstreamTimeoutError'
  | 'UpstreamTooLargeError'
  | 'UpstreamNetworkError';

/**
 * Fixed-class upstream failure. The message is constant and never carries the
 * upstream URL, headers or body. Only `response.status` is exposed, which the
 * tool layer reports as `HTTP <status>`.
 */
export class UpstreamError extends Error {
  readonly response?: { status: number };

  constructor(name: UpstreamErrorClass, status?: number) {
    super(name === 'UpstreamHttpError' ? `Upstream HTTP error ${status}` : name);
    this.name = name;
    if (status !== undefined) this.response = { status };
  }
}

/** Maps any axios failure to a fixed class, dropping `config` (it holds the Authorization header). */
export function mapUpstreamError(error: unknown): UpstreamError {
  if (!isAxiosError(error)) return new UpstreamError('UpstreamNetworkError');
  const status = error.response?.status;
  if (typeof status === 'number') {
    if (status >= 300 && status < 400) return new UpstreamError('UpstreamRedirectError', status);
    return new UpstreamError('UpstreamHttpError', status);
  }
  if (error.code === 'ECONNABORTED' || error.code === 'ETIMEDOUT') {
    return new UpstreamError('UpstreamTimeoutError');
  }
  if (error.code === 'ERR_FR_TOO_MANY_REDIRECTS' || error.code === 'ERR_FR_MAX_BODY_LENGTH_EXCEEDED') {
    return new UpstreamError(
      error.code === 'ERR_FR_TOO_MANY_REDIRECTS' ? 'UpstreamRedirectError' : 'UpstreamTooLargeError'
    );
  }
  if (/maxContentLength|maxBodyLength/.test(error.message)) {
    return new UpstreamError('UpstreamTooLargeError');
  }
  return new UpstreamError('UpstreamNetworkError');
}

/** Builds the hardened axios client shared by both providers. */
export function createUpstreamClient(baseURL: string, bearerToken?: string): AxiosInstance {
  const client = axios.create({
    baseURL,
    headers: {
      'Accept': 'application/fhir+json',
      'Content-Type': 'application/fhir+json',
      ...(bearerToken && { 'Authorization': `Bearer ${bearerToken}` })
    },
    timeout: UPSTREAM_TIMEOUT_MS,
    maxRedirects: 0,
    maxContentLength: MAX_UPSTREAM_BODY_BYTES,
    maxBodyLength: MAX_UPSTREAM_BODY_BYTES
  });
  client.interceptors.response.use(undefined, (error: unknown) => Promise.reject(mapUpstreamError(error)));
  return client;
}
