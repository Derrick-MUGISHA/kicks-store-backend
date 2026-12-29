export type AuthMethod = 'password' | 'otp' | 'github' | 'microsoft' | 'google';
export type AuthProvider = 'email' | 'github' | 'microsoft' | 'google';
export type OtpPurpose = 'email_verification' | 'login' | 'password_reset';

export interface AuthenticatedUser {
  id: string;
  email: string;
  sessionId: string;
}

export interface HttpRequestLike {
  headers: Record<string, string | string[] | undefined>;
  ip?: string;
  socket?: { remoteAddress?: string };
  user?: AuthenticatedUser;
}

export interface SessionMetadata {
  profileKey?: string;
  deviceToken?: string;
  timezone?: string;
  operatingSystem: string;
  browser: string;
  ipAddress: string | null;
  deviceName: string | null;
}

export interface RequestContext extends SessionMetadata {
  timezone: string;
  userAgent: string | undefined;
}

export interface UserProfile {
  id: string;
  email: string;
  emailVerifiedAt: string | null;
  timezone: string;
  operatingSystem: string;
  browser: string;
  registrationMethod: AuthMethod;
  registrationProvider: AuthProvider;
  createdAt: string;
}

export interface AuthResponse {
  accessToken: string;
  refreshToken: string;
}

export interface LoginChallenge {
  otpRequired: true;
  message: string;
}
