import { describe, expect, it } from 'vitest';
import {
  DEFAULT_API_BASE_URL,
  LOCAL_API_BASE_URL,
  normalizeApiBaseUrl,
} from '../../browser-extension/src/core/backend-config';

describe('backend API configuration', () => {
  it('accepts only the hosted origin or local loopback origin', () => {
    expect(normalizeApiBaseUrl(DEFAULT_API_BASE_URL)).toBe(DEFAULT_API_BASE_URL);
    expect(normalizeApiBaseUrl(LOCAL_API_BASE_URL)).toBe(LOCAL_API_BASE_URL);
  });

  it('rejects paths, credentials, queries and unrelated origins', () => {
    expect(normalizeApiBaseUrl(`${DEFAULT_API_BASE_URL}/admin`)).toBeNull();
    expect(normalizeApiBaseUrl('https://attacker.example')).toBeNull();
    expect(normalizeApiBaseUrl('https://user:pass@host')).toBeNull();
    expect(normalizeApiBaseUrl(`${DEFAULT_API_BASE_URL}?token=secret`)).toBeNull();
  });
});
