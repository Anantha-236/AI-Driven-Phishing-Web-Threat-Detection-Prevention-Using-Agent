import { describe, expect, it } from 'vitest';
import {
  createPublicDomainIntelligence,
  getRegistrableDomain,
  normalizePublicDomainHostname,
} from '../../browser-extension/src/core/public-domain-intelligence';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('public domain intelligence', () => {
  it('only accepts public DNS hostnames and rejects paths, addresses, and reserved names', () => {
    expect(normalizePublicDomainHostname('Example.COM')).toBe('example.com');
    expect(normalizePublicDomainHostname('secure.example.com/path')).toBeNull();
    expect(normalizePublicDomainHostname('127.0.0.1')).toBeNull();
    expect(normalizePublicDomainHostname('host.example.invalid')).toBeNull();
    expect(normalizePublicDomainHostname('workstation.local')).toBeNull();
    expect(getRegistrableDomain('login.example.co.uk')).toBe('example.co.uk');
    expect(getRegistrableDomain('tenant.github.io')).toBe('tenant.github.io');
  });

  it('uses public DNS and the IANA-selected HTTPS RDAP service and returns reduced evidence', async () => {
    const fetcher: typeof fetch = async (input, init) => {
      const url = new URL(String(input));
      expect(init?.credentials).toBe('omit');
      expect(init?.redirect).toBe('error');
      if (url.hostname === 'data.iana.org') {
        return jsonResponse({
          services: [[['com'], ['https://rdap.registry.com/v1/']]],
        });
      }
      if (url.hostname === 'dns.google') {
        return jsonResponse({
          Status: 0,
          Answer: url.searchParams.get('type') === '1'
            ? [{ type: 1, data: '8.8.8.8' }]
            : [{ type: 28, data: '2001:4860:4860::8888' }],
        });
      }
      if (url.hostname === 'rdap.registry.com') {
        return jsonResponse({
          events: [
            { eventAction: 'registration', eventDate: '2020-01-01T00:00:00Z' },
            { eventAction: 'last changed', eventDate: '2025-01-01T00:00:00Z' },
          ],
          entities: [{ vcardArray: ['private data must not be copied'] }],
        });
      }
      throw new Error(`Unexpected external endpoint: ${url.hostname}`);
    };

    const result = await createPublicDomainIntelligence(fetcher).lookup('www.example.com');

    expect(result.hostname).toBe('www.example.com');
    expect(result.registrable_domain).toBe('example.com');
    expect(result.dns).toEqual({
      status: 'RESOLVED',
      ipv4_records: 1,
      ipv6_records: 1,
      private_address_records: 0,
    });
    expect(result.registration.queried_domain).toBe('example.com');
    expect(result.registration.registered_at).toBe('2020-01-01T00:00:00.000Z');
    expect(result.registration.age_days).toBeGreaterThan(0);
    expect(result.registration.registry_host).toBe('rdap.registry.com');
    expect(JSON.stringify(result)).not.toContain('private data');
  });

  it('marks private DNS answers without exposing the returned IP addresses', async () => {
    const fetcher: typeof fetch = async input => {
      const url = new URL(String(input));
      if (url.hostname === 'data.iana.org') {
        return jsonResponse({ services: [[['com'], ['https://rdap.registry.com/v1/']]] });
      }
      if (url.hostname === 'dns.google') {
        return jsonResponse({
          Status: 0,
          Answer: url.searchParams.get('type') === '1'
            ? [{ type: 1, data: '169.254.169.254' }]
            : [],
        });
      }
      return jsonResponse({}, 404);
    };

    const result = await createPublicDomainIntelligence(fetcher).lookup('metadata-check.com');

    expect(result.dns.status).toBe('RESOLVED');
    expect(result.dns.private_address_records).toBe(1);
    expect(JSON.stringify(result)).not.toContain('169.254.169.254');
  });

  it('does not convert missing DNS or RDAP responses into positive evidence', async () => {
    const fetcher: typeof fetch = async input => {
      const url = new URL(String(input));
      if (url.hostname === 'data.iana.org') {
        return jsonResponse({ services: [[['com'], ['https://rdap.registry.com/v1/']]] });
      }
      if (url.hostname === 'dns.google') return jsonResponse({ Status: 3 });
      return jsonResponse({}, 404);
    };

    const result = await createPublicDomainIntelligence(fetcher).lookup('not-registered.example.com');

    expect(result.dns.status).toBe('NXDOMAIN');
    expect(result.registration.status).toBe('NO_RECORD');
    expect(result.registration.age_days).toBeNull();
  });
});
