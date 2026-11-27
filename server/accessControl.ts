import type { UserAccount } from '../src/types.js';

export function hasWorkspaceAccess(
  user: Pick<UserAccount, 'role' | 'assignedWorkspaceIds' | 'ownWorkspacesOnly'>,
  workspaceId: string
): boolean {
  if (user.role === 'lead' && !user.ownWorkspacesOnly) return true;
  return user.assignedWorkspaceIds.includes(workspaceId);
}

export function usesGlobalStats(
  user: Pick<UserAccount, 'role' | 'ownWorkspacesOnly'>
): boolean {
  return user.role === 'lead' && !user.ownWorkspacesOnly;
}

export function canManageTargetUser(
  actor: Pick<UserAccount, 'id' | 'role' | 'ownWorkspacesOnly'>,
  target: Pick<UserAccount, 'id' | 'managedById'>
): boolean {
  if (actor.role !== 'lead') return false;
  if (!actor.ownWorkspacesOnly) return true;
  return target.id === actor.id || target.managedById === actor.id;
}

export function resolveInternalBaseUrl(
  headers: Record<string, string | string[] | undefined>,
  env: NodeJS.ProcessEnv = process.env
): string {
  if (env.VERCEL || env.VERCEL_URL) {
    const rawHost = headers['x-forwarded-host'] || headers.host || env.VERCEL_URL || '';
    const host = Array.isArray(rawHost) ? rawHost[0] : rawHost;
    if (host) {
      const clean = host.replace(/^https?:\/\//, '');
      return `https://${clean}`;
    }
  }
  const port = Number(env.PORT) || 3000;
  return `http://127.0.0.1:${port}`;
}
