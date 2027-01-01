import { parseCookieValue } from './auth.utils.js';
import { isIP } from 'node:net';
import type {
  HttpRequestLike,
  RequestContext,
  SessionMetadata,
} from './auth.types.js';

export interface ParsedUserAgent {
  operatingSystem: string;
  browser: string;
}

export function normalizeTimezone(value: string | undefined): string {
  const input = value?.trim();
  if (!input) return 'UTC';

  try {
    return new Intl.DateTimeFormat('en-US', {
      timeZone: input,
    }).resolvedOptions().timeZone;
  } catch {
    throw new RangeError('Invalid timezone');
  }
}

export function parseUserAgent(userAgent: string | undefined): ParsedUserAgent {
  if (!userAgent) {
    return { operatingSystem: 'Unknown', browser: 'Unknown' };
  }

  return {
    operatingSystem: detectOperatingSystem(userAgent),
    browser: detectBrowser(userAgent),
  };
}

export function getHeader(
  request: HttpRequestLike,
  name: string,
): string | undefined {
  const value = request.headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}

export function getRequestContext(request: HttpRequestLike): RequestContext {
  const timezoneHeader = getHeader(request, 'x-timezone');
  let timezone = 'UTC';
  try {
    timezone = normalizeTimezone(timezoneHeader);
  } catch {
    // Ignore malformed timezone headers for session metadata.
  }

  const userAgent = getHeader(request, 'user-agent');
  const { operatingSystem, browser } = parseUserAgent(userAgent);
  const ipAddress = normalizeIp(request.ip ?? request.socket?.remoteAddress);
  const deviceName =
    operatingSystem !== 'Unknown' || browser !== 'Unknown'
      ? `${browser} on ${operatingSystem}`
      : null;

  return {
    timezone,
    profileKey: getHeader(request, 'x-profile-key'),
    deviceToken: parseCookieValue(getHeader(request, 'cookie'), 'kicks_device'),
    userAgent,
    operatingSystem,
    browser,
    ipAddress,
    deviceName,
  };
}

export function toSessionMetadata(context: RequestContext): SessionMetadata {
  return {
    profileKey: context.profileKey,
    deviceToken: context.deviceToken,
    timezone: context.timezone,
    operatingSystem: context.operatingSystem,
    browser: context.browser,
    ipAddress: context.ipAddress,
    deviceName: context.deviceName,
  };
}

export function normalizeIp(value: string | undefined): string | null {
  if (!value) return null;
  const ip = value.startsWith('::ffff:') ? value.slice(7) : value;
  return isIP(ip) ? ip : null;
}

function detectOperatingSystem(userAgent: string): string {
  const patterns: Array<[RegExp, string]> = [
    [/Windows NT 10\.0/i, 'Windows 10/11'],
    [/Windows NT 6\.3/i, 'Windows 8.1'],
    [/Windows NT 6\.1/i, 'Windows 7'],
    [/Windows/i, 'Windows'],
    [/Android/i, 'Android'],
    [/(iPhone|iPad|iPod)/i, 'iOS'],
    [/Mac OS X/i, 'macOS'],
    [/CrOS/i, 'ChromeOS'],
    [/Linux/i, 'Linux'],
  ];

  for (const [pattern, name] of patterns) {
    if (pattern.test(userAgent)) return name;
  }
  return 'Unknown';
}

function detectBrowser(userAgent: string): string {
  const patterns: Array<[RegExp, string]> = [
    [/Edg(?:A|iOS)?\/([\d.]+)/i, 'Edge'],
    [/OPR\/([\d.]+)/i, 'Opera'],
    [/(?:Chrome|CriOS)\/([\d.]+)/i, 'Chrome'],
    [/(?:Firefox|FxiOS)\/([\d.]+)/i, 'Firefox'],
    [/Version\/([\d.]+).*Safari\//i, 'Safari'],
  ];

  for (const [pattern, name] of patterns) {
    const match = pattern.exec(userAgent);
    if (match) {
      const major = match[1]?.split('.')[0];
      return major ? `${name} ${major}` : name;
    }
  }
  return 'Unknown';
}
