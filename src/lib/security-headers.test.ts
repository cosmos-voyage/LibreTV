import { describe, expect, it } from 'vitest';
import {
  CONTENT_SECURITY_POLICY_REPORT_ONLY,
  CSP_REPORT_ONLY_HEADER_NAME,
  SECURITY_HEADERS,
} from './security-headers';

function directive(name: string): string {
  const found = CONTENT_SECURITY_POLICY_REPORT_ONLY.split(';').map((part) => part.trim()).find((part) =>
    part === name || part.startsWith(`${name} `)
  );
  expect(found, name).toBeTruthy();
  return found!;
}

describe('security headers', () => {
  it('只下发 Report-Only，并带上基础安全响应头与禁索引头', () => {
    expect(SECURITY_HEADERS.map((header) => header.key)).toEqual([
      'Content-Security-Policy-Report-Only',
      'X-Content-Type-Options',
      'X-Frame-Options',
      'Referrer-Policy',
      'Permissions-Policy',
      'X-Robots-Tag',
    ]);
    expect(CSP_REPORT_ONLY_HEADER_NAME).toBe('Content-Security-Policy-Report-Only');
    expect(SECURITY_HEADERS[0]?.value).toBe(CONTENT_SECURITY_POLICY_REPORT_ONLY);
    expect(SECURITY_HEADERS[1]).toEqual({ key: 'X-Content-Type-Options', value: 'nosniff' });
    expect(SECURITY_HEADERS[2]).toEqual({ key: 'X-Frame-Options', value: 'SAMEORIGIN' });
    expect(SECURITY_HEADERS[3]).toEqual({ key: 'Referrer-Policy', value: 'no-referrer' });
    expect(SECURITY_HEADERS[4]).toEqual({
      key: 'Permissions-Policy',
      value: 'camera=(), microphone=(), geolocation=()',
    });
    expect(SECURITY_HEADERS[5]).toEqual({ key: 'X-Robots-Tag', value: 'noindex, nofollow' });
    expect(SECURITY_HEADERS.some((header) => header.key === 'Content-Security-Policy')).toBe(false);
    expect(SECURITY_HEADERS.some((header) => header.key === 'Strict-Transport-Security')).toBe(false);
  });

  it('放行本站实际会用到的脚本、样式、图片、接口和媒体，且不升级 http', () => {
    expect(directive('default-src')).toBe("default-src 'self'");
    expect(directive('script-src')).toContain("'self'");
    expect(directive('script-src')).toContain("'unsafe-inline'");
    expect(directive('script-src')).not.toContain("'unsafe-eval'");
    expect(directive('script-src')).not.toContain('https:');
    expect(directive('style-src')).toContain("'unsafe-inline'");
    expect(directive('img-src')).toContain('https:');
    expect(directive('img-src')).toContain('http:');
    expect(directive('img-src')).toContain('blob:');
    expect(directive('img-src')).toContain('data:');
    expect(directive('media-src')).toContain('blob:');
    expect(directive('media-src')).toContain('https:');
    expect(directive('media-src')).toContain('http:');
    expect(directive('connect-src')).toContain("'self'");
    expect(directive('connect-src')).toContain('https:');
    expect(directive('connect-src')).toContain('http:');
    expect(directive('worker-src')).toContain('blob:');
    expect(directive('object-src')).toBe('object-src \'none\'');
    expect(CONTENT_SECURITY_POLICY_REPORT_ONLY).not.toContain('upgrade-insecure-requests');
    expect(CONTENT_SECURITY_POLICY_REPORT_ONLY.endsWith(';')).toBe(false);
  });
});
