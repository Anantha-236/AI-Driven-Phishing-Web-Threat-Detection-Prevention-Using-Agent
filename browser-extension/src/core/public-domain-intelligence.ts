import { getDomain } from 'tldts';

export type PublicLookupStatus = 'FOUND' | 'NO_RECORD' | 'UNAVAILABLE';
export type DnsLookupStatus = 'RESOLVED' | 'NO_RECORDS' | 'NXDOMAIN' | 'UNAVAILABLE';

export interface PublicDomainIntelligence {
  hostname: string;
  registrable_domain: string | null;
  checked_at: number;
  dns: {
    status: DnsLookupStatus;
    ipv4_records: number;
    ipv6_records: number;
    private_address_records: number;
  };
  registration: {
    status: PublicLookupStatus;
    queried_domain: string | null;
    registered_at: string | null;
    age_days: number | null;
    registry_host: string | null;
  };
}
interface DnsResponse {
  Status?: number;
  Answer?: Array<{ type?: number; data?: string }>;
}

interface RdapBootstrap {
  services?: unknown[];
}

interface RdapDomain {
  events?: Array<{ eventAction?: string; eventDate?: string }>;
}

const DNS_ENDPOINT = 'https://dns.google/resolve';
const RDAP_BOOTSTRAP_ENDPOINT = 'https://data.iana.org/rdap/dns.json';
const REQUEST_TIMEOUT_MS = 6_000;

export function normalizePublicDomainHostname(input: unknown): string | null {
  if (typeof input !== 'string' || !input || input.length > 253 || /[\\/:?#@%\s]/.test(input)) return null;
  let hostname: string;
  try {
    hostname = new URL(`https://${input}`).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return null;
  }

  if (hostname.length > 253) return null;
  const labels = hostname.split('.');
  if (labels.length < 2 || labels.some(label =>
    label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
  )) return null;

  if (
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) ||
    ['localhost', 'local', 'test', 'invalid', 'example', 'internal', 'lan'].includes(labels[labels.length - 1]) ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.home.arpa') ||
    hostname.endsWith('.onion')
  ) return null;

  return hostname;
}

export function getRegistrableDomain(input: unknown): string | null {
  const hostname = normalizePublicDomainHostname(input);
  return hostname ? getDomain(hostname, { allowPrivateDomains: true }) : null;
}

function isPrivateOrReservedAddress(value: string, type: number): boolean {
  if (type === 1) {
    const parts = value.split('.').map(Number);
    if (parts.length !== 4 || parts.some(part => !Number.isInteger(part) || part < 0 || part > 255)) return true;
    const [a, b, c] = parts;
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 0 || b === 168)) ||
      (a === 198 && (b === 18 || b === 19 || b === 51)) ||
      (a === 203 && b === 0 && c === 113);
  }

  const address = value.toLowerCase();
  return address === '::' || address === '::1' ||
    address.startsWith('fc') || address.startsWith('fd') ||
    /^fe[89ab]/.test(address) ||
    (address.startsWith('::ffff:') && isPrivateOrReservedAddress(address.slice(7), 1));
}

async function lookupDns(hostname: string, fetcher: typeof fetch): Promise<PublicDomainIntelligence['dns']> {
  const queried = await Promise.all([1, 28].map(async type => {
    try {
      const url = new URL(DNS_ENDPOINT);
      url.searchParams.set('name', hostname);
      url.searchParams.set('type', String(type));
      const response = await fetcher(url, {
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (!response.ok) return null;
      return await response.json() as DnsResponse;
    } catch {
      return null;
    }
  }));

  const valid = queried.filter((result): result is DnsResponse => result !== null);
  const answers = valid.flatMap(result => result.Answer ?? []);
  const ipv4 = answers.filter(answer => answer.type === 1 && typeof answer.data === 'string');
  const ipv6 = answers.filter(answer => answer.type === 28 && typeof answer.data === 'string');
  const privateAddressRecords = answers.filter(answer =>
    (answer.type === 1 || answer.type === 28) &&
    typeof answer.data === 'string' &&
    isPrivateOrReservedAddress(answer.data, answer.type),
  ).length;

  let status: DnsLookupStatus;
  if (ipv4.length + ipv6.length > 0) {
    status = 'RESOLVED';
  } else if (valid.length === 2 && valid.every(result => result.Status === 3)) {
    status = 'NXDOMAIN';
  } else if (valid.length === 2 && valid.every(result => result.Status === 0)) {
    status = 'NO_RECORDS';
  } else {
    status = 'UNAVAILABLE';
  }

  return {
    status,
    ipv4_records: ipv4.length,
    ipv6_records: ipv6.length,
    private_address_records: privateAddressRecords,
  };
}

function getRdapEndpoint(hostname: string, bootstrap: RdapBootstrap): string | null {
  const tld = hostname.split('.').pop();
  if (!tld || !Array.isArray(bootstrap.services)) return null;

  for (const service of bootstrap.services) {
    if (!Array.isArray(service) || !Array.isArray(service[0]) || !Array.isArray(service[1])) continue;
    if (!service[0].includes(tld)) continue;
    const endpoint = service[1].find((candidate): candidate is string =>
      typeof candidate === 'string' && candidate.startsWith('https://'),
    );
    if (endpoint) {
      try {
        const url = new URL(endpoint);
        if (!normalizePublicDomainHostname(url.hostname)) continue;
        return endpoint.endsWith('/') ? endpoint : `${endpoint}/`;
      } catch {
        continue;
      }
    }
  }
  return null;
}

async function lookupRegistration(
  domain: string,
  fetcher: typeof fetch,
  loadBootstrap: () => Promise<RdapBootstrap>,
  now: number,
): Promise<PublicDomainIntelligence['registration']> {
  try {
    const bootstrap = await loadBootstrap();
    const endpoint = getRdapEndpoint(domain, bootstrap);
    if (!endpoint) return { status: 'UNAVAILABLE', queried_domain: domain, registered_at: null, age_days: null, registry_host: null };
    const registryHost = new URL(endpoint).hostname;
    const response = await fetcher(`${endpoint}domain/${encodeURIComponent(domain)}`, {
      credentials: 'omit',
      cache: 'no-store',
      headers: { Accept: 'application/rdap+json, application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (response.status === 404 || response.status === 400) {
      return { status: 'NO_RECORD', queried_domain: domain, registered_at: null, age_days: null, registry_host: registryHost };
    }
    if (!response.ok) {
      return { status: 'UNAVAILABLE', queried_domain: domain, registered_at: null, age_days: null, registry_host: registryHost };
    }

    const record = await response.json() as RdapDomain;
    const registration = (record.events ?? [])
      .filter(event => event.eventAction?.toLowerCase() === 'registration' && typeof event.eventDate === 'string')
      .map(event => event.eventDate!)
      .filter(value => Number.isFinite(Date.parse(value)))
      .sort((left, right) => Date.parse(left) - Date.parse(right))[0];
    if (!registration) {
      return { status: 'FOUND', queried_domain: domain, registered_at: null, age_days: null, registry_host: registryHost };
    }
    return {
      status: 'FOUND',
      queried_domain: domain,
      registered_at: new Date(registration).toISOString(),
      age_days: Math.max(0, Math.floor((now - Date.parse(registration)) / 86_400_000)),
      registry_host: registryHost,
    };
  } catch {
    return { status: 'UNAVAILABLE', queried_domain: domain, registered_at: null, age_days: null, registry_host: null };
  }
}

export function createPublicDomainIntelligence(fetcher: typeof fetch = fetch) {
  let bootstrapRequest: Promise<RdapBootstrap> | null = null;
  const loadBootstrap = (): Promise<RdapBootstrap> => {
    if (!bootstrapRequest) {
      bootstrapRequest = (async () => {
        const response = await fetcher(RDAP_BOOTSTRAP_ENDPOINT, {
          credentials: 'omit',
          cache: 'no-store',
          redirect: 'error',
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
        if (!response.ok) throw new Error('IANA RDAP bootstrap is unavailable.');
        return await response.json() as RdapBootstrap;
      })().catch(error => {
        bootstrapRequest = null;
        throw error;
      });
    }
    return bootstrapRequest;
  };

  return {
    async lookup(input: unknown): Promise<PublicDomainIntelligence> {
      const hostname = normalizePublicDomainHostname(input);
      if (!hostname) throw new Error('Public lookups require a public DNS hostname.');
      const now = Date.now();
      const registrableDomain = getRegistrableDomain(hostname);
      const [dns, registration] = await Promise.all([
        lookupDns(hostname, fetcher),
        registrableDomain
          ? lookupRegistration(registrableDomain, fetcher, loadBootstrap, now)
          : Promise.resolve({
            status: 'UNAVAILABLE' as const,
            queried_domain: null,
            registered_at: null,
            age_days: null,
            registry_host: null,
          }),
      ]);
      return { hostname, registrable_domain: registrableDomain, checked_at: now, dns, registration };
    },
  };
}
