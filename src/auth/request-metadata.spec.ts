import { normalizeTimezone, parseUserAgent } from './request-metadata.js';

describe('request metadata', () => {
  it('extracts the browser and operating system from a user agent', () => {
    expect(
      parseUserAgent(
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      ),
    ).toEqual({ operatingSystem: 'Windows 10/11', browser: 'Chrome 131' });

    expect(
      parseUserAgent(
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
      ),
    ).toEqual({ operatingSystem: 'macOS', browser: 'Safari 18' });

    expect(
      parseUserAgent(
        'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0',
      ),
    ).toEqual({ operatingSystem: 'Linux', browser: 'Firefox 133' });
  });

  it('uses safe fallbacks when metadata is missing', () => {
    expect(parseUserAgent(undefined)).toEqual({
      operatingSystem: 'Unknown',
      browser: 'Unknown',
    });
    expect(normalizeTimezone(undefined)).toBe('UTC');
  });

  it('canonicalizes IANA timezones and rejects invalid ones', () => {
    expect(normalizeTimezone('africa/kampala')).toBe('Africa/Kampala');
    expect(() => normalizeTimezone('Mars/Olympus')).toThrow('Invalid timezone');
  });
});
