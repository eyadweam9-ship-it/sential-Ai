import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';

export interface AuthUserPayload {
  id: number;
  email: string;
  name: string;
  role: string;
}

export interface AuthenticatedRequest extends Request {
  user?: AuthUserPayload;
}

/**
 * Single source of the JWT signing secret.
 * No hardcoded fallback: a secret published in the source code lets anyone forge admin tokens.
 * If JWT_SECRET is not configured, a random per-process secret is used (tokens reset on restart).
 */
export const JWT_SECRET: string = (() => {
  const configured = (process.env.JWT_SECRET || '').trim();
  if (configured) return configured;
  console.warn('⚠️  JWT_SECRET is not set in .env — using a random secret; sessions will reset on restart.');
  return crypto.randomBytes(48).toString('hex');
})();

export const requireAdminAuth = (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({
      success: false,
      error: 'Authentication required. No token provided.',
    });
    return;
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, JWT_SECRET) as AuthUserPayload;

    if (!decoded.role || decoded.role.toUpperCase() !== 'ADMIN') {
      res.status(403).json({
        success: false,
        error: 'Access denied: Administrator privileges required (role must be admin).',
      });
      return;
    }

    req.user = decoded;
    next();
  } catch (error) {
    res.status(401).json({
      success: false,
      error: 'Invalid or expired token. Please log in again.',
    });
  }
};

/**
 * Reads the JWT from "Authorization: Bearer <token>", or for GET links opened in a new tab
 * (report views, CSV/patch downloads) from the ?token= query parameter.
 */
function extractToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.split(' ')[1] || null;
  }
  if (req.method === 'GET' && typeof req.query.token === 'string' && req.query.token.trim()) {
    return req.query.token.trim();
  }
  return null;
}

export const requireAuth = (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
  const token = extractToken(req);

  if (!token) {
    res.status(401).json({
      success: false,
      error: 'Authentication required. No token provided.',
    });
    return;
  }


  try {
    const decoded = jwt.verify(token, JWT_SECRET) as AuthUserPayload;
    req.user = decoded;
    next();
  } catch (error) {
    res.status(401).json({
      success: false,
      error: 'Invalid or expired token. Please log in again.',
    });
  }
};

/**
 * Optional Authentication:
 * Extracts user details from Bearer token if present, but does not block requests without token.
 * Populates req.user for multi-tenancy and data isolation.
 */
export const optionalAuth = (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
  const authHeader = req.headers.authorization;

  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.split(' ')[1];
    try {
      const decoded = jwt.verify(token, JWT_SECRET) as AuthUserPayload;
      req.user = decoded;
    } catch {
      // Invalid/expired token - proceed as guest
    }
  }

  next();
};
