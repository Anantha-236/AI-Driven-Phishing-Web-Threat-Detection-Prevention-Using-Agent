import { identifyOrigin } from './profiles/service-profiles';

const REDIRECT_PARAMETERS = new Set([
  'adurl',
  'continue',
  'destination',
  'dest',
  'forward',
  'goto',
  'link',
  'next',
  'out',
  'q',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'return',
  'return_to',
  'return_url',
  'target',
  'to',
  'u',
  'url',
]);

export interface LinkTargetAnalysis {
  targetUrl: string | null;
  targetHost: string | null;
  targetScheme: string | null;
  pageHost: string | null;
  sameHostAsPage: boolean | null;
  redirectTargetUrl: string | null;
  redirectTargetHost: string | null;
  redirectRelation: 'SAME_HOST' | 'CROSS_HOST' | 'UNRESOLVED' | null;
  reasons: string[];
  lookupUrls: string[];
}

function extractRedirectTarget(url: URL): URL | null {
  for (const [key, value] of url.searchParams) {
    if (!REDIRECT_PARAMETERS.has(key.toLowerCase()) || !value) continue;

    let decoded = value.trim();
    for (let attempt = 0; attempt < 3; attempt++) {
      if (/^(?:https?:\/\/|\/\/|\/|\.\/|\.\.\/)/i.test(decoded)) {
        try {
          const candidate = new URL(decoded, url.origin);
          if (candidate.protocol === 'http:' || candidate.protocol === 'https:') {
            return candidate;
          }
        } catch {
          break;
        }
      }

      try {
        const next = decodeURIComponent(decoded);
        if (next === decoded) break;
        decoded = next;
      } catch {
        break;
      }
    }
  }

  return null;
}

export function analyzeLinkTarget(href: string, pageUrl: string): LinkTargetAnalysis {
  let page: URL | null = null;
  try {
    page = new URL(pageUrl);
  } catch {
    page = null;
  }

  let target: URL;
  try {
    target = new URL(href, pageUrl);
  } catch {
    return {
      targetUrl: null,
      targetHost: null,
      targetScheme: null,
      pageHost: page?.hostname.toLowerCase() ?? null,
      sameHostAsPage: null,
      redirectTargetUrl: null,
      redirectTargetHost: null,
      redirectRelation: null,
      reasons: ['INVALID_LINK_TARGET'],
      lookupUrls: [],
    };
  }

  const isHttp = target.protocol === 'http:' || target.protocol === 'https:';
  const pageHost = page?.hostname.toLowerCase() ?? null;
  const targetHost = isHttp ? target.hostname.toLowerCase() : null;
  const redirectTarget = isHttp ? extractRedirectTarget(target) : null;
  const redirectTargetHost = redirectTarget?.hostname.toLowerCase() ?? null;
  const reasons: string[] = [];

  if (!isHttp && ['javascript:', 'data:', 'vbscript:'].includes(target.protocol)) {
    reasons.push('ACTIVE_OR_NON_WEB_LINK');
  }
  if (isHttp && (target.username || target.password)) reasons.push('URL_CONTAINS_CREDENTIALS');
  if (page?.protocol === 'https:' && target.protocol === 'http:') reasons.push('HTTPS_DOWNGRADE');
  if (isHttp && identifyOrigin(target.origin).status === 'POSSIBLE_IMPERSONATION') {
    reasons.push('POSSIBLE_BRAND_IMPERSONATION');
  }
  if (redirectTarget && identifyOrigin(redirectTarget.origin).status === 'POSSIBLE_IMPERSONATION') {
    reasons.push('POSSIBLE_BRAND_IMPERSONATION');
  }

  let redirectRelation: LinkTargetAnalysis['redirectRelation'] = null;
  if (redirectTarget) {
    redirectRelation = redirectTarget.hostname.toLowerCase() === target.hostname.toLowerCase()
      ? 'SAME_HOST'
      : 'CROSS_HOST';
    reasons.push(redirectRelation === 'CROSS_HOST' ? 'CROSS_HOST_REDIRECT' : 'SAME_HOST_REDIRECT');
  } else if (isHttp && /(?:redirect|url|out|away|forward)/i.test(target.pathname)) {
    redirectRelation = 'UNRESOLVED';
    reasons.push('REDIRECT_DESTINATION_UNRESOLVED');
  }

  const lookupUrls = isHttp ? [target.href] : [];
  if (redirectTarget && !lookupUrls.includes(redirectTarget.href)) {
    lookupUrls.push(redirectTarget.href);
  }

  return {
    targetUrl: isHttp ? target.href : null,
    targetHost,
    targetScheme: target.protocol.slice(0, -1),
    pageHost,
    sameHostAsPage: targetHost && pageHost ? targetHost === pageHost : null,
    redirectTargetUrl: redirectTarget?.href ?? null,
    redirectTargetHost,
    redirectRelation,
    reasons,
    lookupUrls,
  };
}
