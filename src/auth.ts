import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import jwt from 'jsonwebtoken';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { Role } from './types.js';
import type { Store } from './store.js';

const JWT_SECRET = process.env.S4_JWT_SECRET ?? 'dev-secret-not-for-prod';

export interface AuthUser {
  id: string;
  email: string;
  role: Role;
  orgId: string;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: AuthUser;
    }
  }
}

export function hashPassword(password: string): string {
  const salt = randomBytes(16).toString('hex');
  const hash = scryptSync(password, salt, 32).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const [salt, hash] = stored.split(':');
  if (!salt || !hash) return false;
  const candidate = scryptSync(password, salt, 32);
  const expected = Buffer.from(hash, 'hex');
  return candidate.length === expected.length && timingSafeEqual(candidate, expected);
}

export function signToken(user: { id: string; email: string; role: Role; orgId: string }): string {
  return jwt.sign({ sub: user.id, email: user.email, role: user.role, orgId: user.orgId }, JWT_SECRET, {
    expiresIn: '1h',
  });
}

export function verifyToken(token: string): AuthUser | null {
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (typeof payload === 'string') return null;
    return {
      id: payload.sub as string,
      email: (payload.email as string) ?? '',
      role: (payload.role as Role) ?? 'member',
      orgId: (payload.orgId as string) ?? '',
    };
  } catch {
    return null;
  }
}

/**
 * Mock-auth mode for staging stands behind Google OAuth/2FA (doc: Mock-Auth mode).
 * Enabled only when S4_MOCK_AUTH=1; client sends
 * `x-saka-auth-override: {"role":"member","userId":"test-b"}`.
 */
export function resolveMockUser(req: Request): AuthUser | null {
  if (process.env.S4_MOCK_AUTH !== '1') return null;
  const header = req.header('x-saka-auth-override');
  if (!header) return null;
  try {
    const parsed = JSON.parse(header) as { role?: Role; userId?: string };
    if (!parsed.userId) return null;
    return {
      id: parsed.userId,
      email: `${parsed.userId}@mock.local`,
      role: parsed.role ?? 'member',
      orgId: 'mock-org',
    };
  } catch {
    return null;
  }
}

export function authMiddleware(store: Store): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const mockUser = resolveMockUser(req);
    if (mockUser) {
      // Mock-auth mode (staging behind Google OAuth/2FA): materialize the
      // override identity in the store so /api/users/me and writes work.
      const existing = store.users.get(mockUser.id);
      const materialized = existing ?? {
        id: mockUser.id,
        email: mockUser.email,
        name: `Mock ${mockUser.id}`,
        role: mockUser.role,
        orgId: mockUser.orgId,
        passwordHash: 'mock:nohash',
      };
      store.users.set(materialized.id, materialized);
      req.user = {
        id: materialized.id,
        email: materialized.email,
        role: materialized.role,
        orgId: materialized.orgId,
      };
      next();
      return;
    }
    const header = req.header('authorization');
    const token = header?.startsWith('Bearer ') ? header.slice('Bearer '.length) : undefined;
    const payload = token ? verifyToken(token) : null;
    if (!payload) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    // Server-side truth: identity comes from the token, authorization
    // attributes are resolved from the store on every request.
    const user = store.users.get(payload.id);
    if (!user) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    req.user = { id: user.id, email: user.email, role: user.role, orgId: user.orgId };
    next();
  };
}

export function roleGuard(required: Role) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    if (req.user.role !== required) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    next();
  };
}
