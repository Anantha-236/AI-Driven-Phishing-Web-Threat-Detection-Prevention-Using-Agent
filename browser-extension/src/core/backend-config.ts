export const DEFAULT_API_BASE_URL =
  'https://ai-driven-phishing-web-threat-detection.onrender.com';
export const LOCAL_API_BASE_URL = 'http://127.0.0.1:8000';
export const API_BASE_URL_STORAGE_KEY = 'capstone-api-base-url';

const ALLOWED_API_BASE_URLS = new Set([
  DEFAULT_API_BASE_URL,
  LOCAL_API_BASE_URL,
]);

export function normalizeApiBaseUrl(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    if (
      url.username ||
      url.password ||
      url.pathname !== '/' ||
      url.search ||
      url.hash
    ) return null;
    const normalized = url.origin;
    return ALLOWED_API_BASE_URLS.has(normalized) ? normalized : null;
  } catch {
    return null;
  }
}

export async function getApiBaseUrl(): Promise<string> {
  try {
    const stored = await chrome.storage.local.get(API_BASE_URL_STORAGE_KEY);
    return normalizeApiBaseUrl(stored[API_BASE_URL_STORAGE_KEY]) ?? DEFAULT_API_BASE_URL;
  } catch {
    return DEFAULT_API_BASE_URL;
  }
}
