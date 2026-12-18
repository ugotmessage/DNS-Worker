/** Stable secrets are fail-closed: never regenerate silently after permission/corruption errors. */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { getDefaultDataDir } from './paths';
import { isStrongJwtSecret } from '../lib/jwt';

export function getOrInitPersistentJwtSecret(dataDir: string = getDefaultDataDir()): string {
  const configured = process.env.JWT_SECRET?.trim();
  if (configured) {
    if (!isStrongJwtSecret(configured)) throw new Error('JWT_SECRET must be a non-placeholder secret of at least 32 characters; migrate encryption keys before rotation');
    return configured;
  }
  const secretFile = path.join(dataDir, '.jwt_secret');
  for (let attempt = 0; attempt < 2; attempt++) {
    let readFd: number | undefined;
    try {
      readFd = fs.openSync(secretFile, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0), 0o600);
      const stat = fs.fstatSync(readFd);
      if (!stat.isFile() || stat.nlink !== 1) throw new Error('Persistent JWT secret must be a unique regular file');
      if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) throw new Error('Persistent JWT secret must have mode 0600');
      if (stat.size > 16_384) throw new Error('Persistent JWT secret is oversized');
      const existing = fs.readFileSync(readFd, 'utf8').trim();
      if (!isStrongJwtSecret(existing)) throw new Error('Existing JWT secret is invalid or weak; explicit encryption-key migration is required');
      return existing;
    } catch (error: any) {
      if (error?.code !== 'ENOENT') throw new Error('Cannot safely read persistent JWT secret; fix volume ownership/permissions without rotating keys', { cause: error });
    } finally { if (readFd !== undefined) fs.closeSync(readFd); }
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    let fd: number | undefined;
    try {
      fd = fs.openSync(secretFile, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
      const secret = crypto.randomBytes(32).toString('hex');
      fs.writeFileSync(fd, secret, 'utf8');
      fs.fsyncSync(fd);
      return secret;
    } catch (error: any) {
      if (error?.code !== 'EEXIST') throw new Error('Cannot persist JWT secret; refusing an ephemeral signing key', { cause: error });
    } finally { if (fd !== undefined) fs.closeSync(fd); }
  }
  throw new Error('Persistent JWT secret initialization race; retry startup');
}
