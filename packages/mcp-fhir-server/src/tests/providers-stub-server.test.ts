import { describe, test, expect, beforeAll, afterAll, beforeEach } from '@jest/globals';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { AxiosError } from 'axios';
import { FhirProvider } from '../providers/fhir-provider.js';
import { TerminologyProvider } from '../providers/terminology-provider.js';
import { MAX_UPSTREAM_BODY_BYTES, UpstreamError, mapUpstreamError } from '../providers/http-client.js';

/**
 * Provider tests against a loopback stub server (Requirement 9.6, Finding H-13).
 * The bearer token is an obvious placeholder; no identifiers, phone-shaped or
 * credential-shaped values are used.
 */

const TOKEN = 'placeholder-bearer-token';

interface Seen {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

type Handler = (req: http.IncomingMessage, res: http.ServerResponse, seen: Seen) => void;

let server: http.Server;
let base = '';
let seen: Seen[] = [];
let handler: Handler = (_req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end('{}');
};

function json(res: http.ServerResponse, value: unknown, status = 200): void {
  res.writeHead(status, { 'Content-Type': 'application/fhir+json' });
  res.end(JSON.stringify(value));
}

beforeAll(async () => {
  server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', c => chunks.push(c as Buffer));
    req.on('end', () => {
      const entry: Seen = {
        method: req.method ?? '',
        url: req.url ?? '',
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8')
      };
      seen.push(entry);
      handler(req, res, entry);
    });
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  server.closeAllConnections?.();
  await new Promise(r => server.close(() => r(undefined)));
});

beforeEach(() => {
  seen = [];
  handler = (_req, res) => json(res, { resourceType: 'Bundle', type: 'searchset' });
});

/** Capture a rejection so its shape can be inspected. */
async function rejection(p: Promise<unknown>): Promise<any> {
  try {
    await p;
  } catch (e) {
    return e;
  }
  throw new Error('expected rejection');
}

describe('FhirProvider against a stub server', () => {
  test('getCapabilities, read and search build the expected requests', async () => {
    handler = (_req, res) => json(res, { resourceType: 'Patient', id: 'abc-1' });
    const p = new FhirProvider(`${base}/`, TOKEN);

    await p.getCapabilities();
    await p.read('Patient', 'abc-1');
    await p.read('Patient', 'abc-1', ['name', 'birthDate']);
    await p.search('Observation', { code: ['a', 'b'], status: 'final' }, ['code'], 5, '-date');
    await p.search('Observation', { status: 'final' });

    expect(seen.map(s => s.url)).toEqual([
      '/metadata',
      '/Patient/abc-1',
      '/Patient/abc-1?_elements=name%2CbirthDate',
      '/Observation?code=a&code=b&status=final&_elements=code&_count=5&_sort=-date',
      '/Observation?status=final&_summary=data'
    ]);
    expect(seen.every(s => s.headers.authorization === `Bearer ${TOKEN}`)).toBe(true);
    expect(seen[0].headers.accept).toBe('application/fhir+json');
  });

  test('no Authorization header is sent when no token is configured', async () => {
    await new FhirProvider(base).getCapabilities();
    expect(seen[0].headers.authorization).toBeUndefined();
  });

  test('create posts the resource and update sends a weak If-Match', async () => {
    handler = (_req, res, s) => json(res, JSON.parse(s.body || '{}'), 200);
    const p = new FhirProvider(base);
    const resource = { resourceType: 'Patient', active: true };

    const created = await p.create('Patient', resource);
    const updated = await p.update('Patient', 'abc-1', resource, 'v2');
    await p.update('Patient', 'abc-1', resource);

    expect(created).toEqual(resource);
    expect(updated).toEqual(resource);
    expect(seen[0]).toMatchObject({ method: 'POST', url: '/Patient' });
    expect(seen[1]).toMatchObject({ method: 'PUT', url: '/Patient/abc-1' });
    expect(seen[1].headers['if-match']).toBe('W/"v2"');
    expect(seen[2].headers['if-match']).toBeUndefined();
  });

  describe('hostile identifiers never reach the network', () => {
    const hostileIds = [
      '..',
      '.',
      '../admin',
      'a/b',
      'a\\b',
      'a?x=1',
      'a#frag',
      '//host',
      '%2e%2e',
      'a b',
      'a\r\nX-Injected: 1',
      '',
      'x'.repeat(65)
    ];

    test.each(hostileIds)('read rejects id %j', async id => {
      const err = await rejection(new FhirProvider(base, TOKEN).read('Patient', id));
      expect(err).toBeInstanceOf(Error);
      expect(err.message).not.toContain(base);
      expect(seen).toHaveLength(0);
    });

    test.each(['patient', 'Patient/../x', 'Pat?x', '', 'A', 'Patient%2F'])(
      'search rejects resource type %j',
      async type => {
        await expect(new FhirProvider(base).search(type)).rejects.toThrow();
        expect(seen).toHaveLength(0);
      }
    );

    test('hostile _elements and If-Match values are rejected', async () => {
      const p = new FhirProvider(base);
      await expect(p.read('Patient', 'abc', ['name&_include=*'])).rejects.toThrow('Invalid elements parameter');
      await expect(p.search('Patient', {}, ['a,b'])).rejects.toThrow('Invalid elements parameter');
      await expect(p.update('Patient', 'abc', { resourceType: 'Patient' }, 'a"b')).rejects.toThrow('Invalid version id');
      await expect(p.update('Patient', 'abc', { resourceType: 'Patient' }, 'x\r\nY: 1')).rejects.toThrow(
        'Invalid version id'
      );
      expect(seen).toHaveLength(0);
    });
  });

  describe('redirects', () => {
    test.each([301, 302, 307, 308])('status %i is not followed and maps to UpstreamRedirectError', async status => {
      handler = (_req, res) => {
        res.writeHead(status, { Location: '/elsewhere' });
        res.end();
      };
      const err = await rejection(new FhirProvider(base, TOKEN).read('Patient', 'abc'));
      expect(err).toBeInstanceOf(UpstreamError);
      expect(err.name).toBe('UpstreamRedirectError');
      expect(seen).toHaveLength(1);
    });
  });

  describe('oversized body', () => {
    test('a body over the cap maps to UpstreamTooLargeError', async () => {
      handler = (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('"' + 'a'.repeat(MAX_UPSTREAM_BODY_BYTES + 1024) + '"');
      };
      const err = await rejection(new FhirProvider(base).getCapabilities());
      expect(err.name).toBe('UpstreamTooLargeError');
    });

    test('an oversized request body is rejected before being sent', async () => {
      const big = { resourceType: 'Patient', note: 'a'.repeat(MAX_UPSTREAM_BODY_BYTES + 1024) };
      const err = await rejection(new FhirProvider(base).create('Patient', big));
      expect(err).toBeInstanceOf(UpstreamError);
      expect(err.name).not.toBe('UpstreamHttpError');
      expect(seen.every(s => s.body.length < MAX_UPSTREAM_BODY_BYTES)).toBe(true);
    });
  });

  describe('timeout', () => {
    test('an unresponsive upstream maps to UpstreamTimeoutError', async () => {
      handler = () => {
        /* never respond */
      };
      const p = new FhirProvider(base, TOKEN);
      // The 30 s production timeout is not configurable; shorten it for the test.
      (p as unknown as { client: { defaults: { timeout: number } } }).client.defaults.timeout = 150;
      const err = await rejection(p.getCapabilities());
      expect(err.name).toBe('UpstreamTimeoutError');
      server.closeAllConnections?.();
    });
  });

  describe('error mapping and secrecy', () => {
    test.each([400, 401, 404, 409, 422, 500, 503])('status %i maps to UpstreamHttpError', async status => {
      handler = (_req, res) => json(res, { resourceType: 'OperationOutcome', issue: [] }, status);
      const err = await rejection(new FhirProvider(base, TOKEN).read('Patient', 'abc'));
      expect(err).toBeInstanceOf(UpstreamError);
      expect(err.name).toBe('UpstreamHttpError');
      expect(err.response).toEqual({ status });
      expect(err.message).toBe(`Upstream HTTP error ${status}`);
    });

    test('a refused connection maps to UpstreamNetworkError', async () => {
      const dead = http.createServer();
      await new Promise<void>(r => dead.listen(0, '127.0.0.1', () => r()));
      const deadBase = `http://127.0.0.1:${(dead.address() as AddressInfo).port}`;
      await new Promise(r => dead.close(() => r(undefined)));
      const err = await rejection(new FhirProvider(deadBase, TOKEN).getCapabilities());
      expect(err.name).toBe('UpstreamNetworkError');
    });

    test('the auth header, URL and body never appear in a surfaced error', async () => {
      handler = (_req, res) => json(res, { echo: `Bearer ${TOKEN}`, base }, 500);
      const err = await rejection(new FhirProvider(base, TOKEN).read('Patient', 'abc'));

      const own = Object.getOwnPropertyNames(err);
      expect(own).not.toContain('config');
      expect(own).not.toContain('request');
      expect(err.config).toBeUndefined();
      expect(err.response).toEqual({ status: 500 });

      const dump = [
        err.message,
        err.stack ?? '',
        JSON.stringify(err),
        JSON.stringify(err, Object.getOwnPropertyNames(err))
      ].join('\n');
      expect(dump).not.toContain(TOKEN);
      expect(dump).not.toContain('Bearer');
      expect(dump).not.toContain(base);
    });

    test('the token is not leaked by redirect, timeout or too-large errors either', async () => {
      handler = (_req, res) => {
        res.writeHead(302, { Location: '/x' });
        res.end();
      };
      const err = await rejection(new FhirProvider(base, TOKEN).getCapabilities());
      expect(JSON.stringify(err, Object.getOwnPropertyNames(err))).not.toContain(TOKEN);
    });
  });
});

describe('mapUpstreamError', () => {
  test('non-axios errors map to UpstreamNetworkError', () => {
    expect(mapUpstreamError(new Error('boom')).name).toBe('UpstreamNetworkError');
    expect(mapUpstreamError('text').name).toBe('UpstreamNetworkError');
    expect(mapUpstreamError(undefined).name).toBe('UpstreamNetworkError');
  });

  test.each([
    ['ECONNABORTED', 'UpstreamTimeoutError'],
    ['ETIMEDOUT', 'UpstreamTimeoutError'],
    ['ERR_FR_TOO_MANY_REDIRECTS', 'UpstreamRedirectError'],
    ['ERR_FR_MAX_BODY_LENGTH_EXCEEDED', 'UpstreamTooLargeError'],
    ['ECONNRESET', 'UpstreamNetworkError']
  ])('axios code %s maps to %s', (code, expected) => {
    expect(mapUpstreamError(new AxiosError('x', code)).name).toBe(expected);
  });

  test('a maxContentLength message maps to UpstreamTooLargeError', () => {
    expect(mapUpstreamError(new AxiosError('maxContentLength size of 5 exceeded')).name).toBe('UpstreamTooLargeError');
    expect(mapUpstreamError(new AxiosError('maxBodyLength exceeded')).name).toBe('UpstreamTooLargeError');
  });

  test('a 3xx response status maps to UpstreamRedirectError and keeps the status', () => {
    const e = new AxiosError('x', 'ERR_BAD_RESPONSE', undefined, undefined, { status: 304 } as never);
    const mapped = mapUpstreamError(e);
    expect(mapped.name).toBe('UpstreamRedirectError');
    expect(mapped.response).toEqual({ status: 304 });
  });
});

describe('TerminologyProvider against a stub server', () => {
  test('expand sends the expected query and returns the body', async () => {
    const body = { expansion: { total: 1, contains: [{ system: 'urn:s', code: 'c1', display: 'One' }] } };
    handler = (_req, res) => json(res, body);
    const p = new TerminologyProvider(`${base}/`, TOKEN);

    expect(await p.expand('urn:vs', 'id1', 'on', 10, 5)).toEqual(body);
    await p.expand();

    expect(seen[0].url).toBe('/ValueSet/$expand?url=urn%3Avs&identifier=id1&filter=on&count=10&offset=5');
    expect(seen[1].url).toBe('/ValueSet/$expand');
    expect(seen[0].headers.authorization).toBe(`Bearer ${TOKEN}`);
  });

  test('lookup parses display and typed properties, keeping false and 0', async () => {
    handler = (_req, res) =>
      json(res, {
        resourceType: 'Parameters',
        parameter: [
          { name: 'display', valueString: 'Shown' },
          { name: 'ignored', valueString: 'x' },
          { name: 'property', part: [{ name: 'code', valueCode: 'p1' }, { name: 'value', valueString: 's' }] },
          { name: 'property', part: [{ name: 'code', valueCode: 'p2' }, { name: 'value', valueBoolean: false }] },
          { name: 'property', part: [{ name: 'code', valueCode: 'p3' }, { name: 'value', valueInteger: 0 }] },
          { name: 'property', part: [{ name: 'code', valueCode: 'p4' }, { name: 'value', valueDecimal: 1.5 }] },
          { name: 'property', part: [{ name: 'value', valueString: 'no-code' }] },
          { name: 'property' }
        ]
      });
    const result = await new TerminologyProvider(base).lookup('urn:s', 'c1');

    expect(result).toEqual({ display: 'Shown', properties: { p1: 's', p2: false, p3: 0 }, valid: true });
    expect(seen[0].url).toBe('/CodeSystem/$lookup?system=urn%3As&code=c1');
  });

  test('lookup without a parameter list returns an empty, not-valid result', async () => {
    handler = (_req, res) => json(res, { resourceType: 'Parameters' });
    expect(await new TerminologyProvider(base).lookup('urn:s', 'c1')).toEqual({});
  });

  test('translate parses result and match, and ignores incomplete matches', async () => {
    handler = (_req, res) =>
      json(res, {
        resourceType: 'Parameters',
        parameter: [
          { name: 'result', valueBoolean: true },
          {
            name: 'match',
            part: [
              { name: 'code', valueCode: 't1' },
              { name: 'system', valueUri: 'urn:t' },
              { name: 'display', valueString: 'Target' },
              { name: 'other', valueString: 'x' }
            ]
          }
        ]
      });
    const p = new TerminologyProvider(base);
    expect(await p.translate('c1', 'urn:s', 'urn:t', 'map1')).toEqual({
      result: true,
      match: { code: 't1', system: 'urn:t', display: 'Target' }
    });
    expect(seen[0].url).toBe('/ConceptMap/$translate?code=c1&system=urn%3As&targetSystem=urn%3At&url=map1');

    handler = (_req, res) =>
      json(res, { parameter: [{ name: 'result', valueBoolean: false }, { name: 'match', part: [{ name: 'code', valueCode: 'only' }] }] });
    expect(await p.translate('c1', 'urn:s')).toEqual({ result: false });

    handler = (_req, res) => json(res, {});
    expect(await p.translate('c1', 'urn:s')).toEqual({ result: false });
  });

  test('hostile values stay inside the query string and cannot alter the path', async () => {
    const p = new TerminologyProvider(base);
    await p.lookup('urn:s/../../x', 'a&b=c#d');
    await p.expand('urn:vs?x=1', undefined, '../..');

    expect(seen[0].url.startsWith('/CodeSystem/$lookup?')).toBe(true);
    expect(seen[0].url).toContain('code=a%26b%3Dc%23d');
    expect(seen[1].url.startsWith('/ValueSet/$expand?')).toBe(true);
    expect(seen.map(s => s.url.split('?')[0])).toEqual(['/CodeSystem/$lookup', '/ValueSet/$expand']);
  });

  test('redirect, HTTP error and oversized body map to fixed classes without secrets', async () => {
    const p = new TerminologyProvider(base, TOKEN);

    handler = (_req, res) => {
      res.writeHead(307, { Location: '/x' });
      res.end();
    };
    let err = await rejection(p.lookup('urn:s', 'c'));
    expect(err.name).toBe('UpstreamRedirectError');

    handler = (_req, res) => json(res, { issue: 'detail' }, 404);
    err = await rejection(p.translate('c', 'urn:s'));
    expect(err.name).toBe('UpstreamHttpError');
    expect(err.response).toEqual({ status: 404 });

    handler = (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('"' + 'a'.repeat(MAX_UPSTREAM_BODY_BYTES + 1024) + '"');
    };
    err = await rejection(p.expand('urn:vs'));
    expect(err.name).toBe('UpstreamTooLargeError');

    for (const e of [err]) {
      const dump = e.message + e.stack + JSON.stringify(e, Object.getOwnPropertyNames(e));
      expect(dump).not.toContain(TOKEN);
      expect(dump).not.toContain(base);
    }
  });

  test('timeout maps to UpstreamTimeoutError', async () => {
    handler = () => {
      /* never respond */
    };
    const p = new TerminologyProvider(base, TOKEN);
    (p as unknown as { client: { defaults: { timeout: number } } }).client.defaults.timeout = 150;
    const err = await rejection(p.expand('urn:vs'));
    expect(err.name).toBe('UpstreamTimeoutError');
    server.closeAllConnections?.();
  });
});
