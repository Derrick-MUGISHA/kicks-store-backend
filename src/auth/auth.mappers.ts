import type { AuthMethod, AuthProvider, UserProfile } from './auth.types.js';

export const USER_PROFILE_COLUMNS = `
  id,
  email,
  email_verified_at,
  timezone,
  operating_system,
  browser,
  registration_method,
  registration_provider,
  created_at
`;

export interface UserProfileRow {
  id: string;
  email: string;
  email_verified_at: Date | null;
  timezone: string;
  operating_system: string;
  browser: string;
  registration_method: AuthMethod;
  registration_provider: AuthProvider;
  created_at: Date;
}

export function toUserProfile(row: UserProfileRow): UserProfile {
  return {
    id: row.id,
    email: row.email,
    emailVerifiedAt: row.email_verified_at
      ? row.email_verified_at.toISOString()
      : null,
    timezone: row.timezone,
    operatingSystem: row.operating_system,
    browser: row.browser,
    registrationMethod: row.registration_method,
    registrationProvider: row.registration_provider,
    createdAt: row.created_at.toISOString(),
  };
}
