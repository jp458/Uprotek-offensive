import { useEffect, useState, type FormEvent } from 'react';
import { Eye, Plus, ShieldAlert, UserCheck } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { ClientWorkspace, UserAccount, UserRole } from '../types';

interface TeamManagementViewProps {
  currentUser: UserAccount;
  workspaces: ClientWorkspace[];
  onImpersonate: (targetUserId: string) => void;
}

export function TeamManagementView({
  currentUser,
  workspaces,
  onImpersonate,
}: TeamManagementViewProps) {
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<UserRole>('pentester');
  const [passcode, setPasscode] = useState('');
  const [selectedWs, setSelectedWs] = useState<string[]>([]);
  const [ownWorkspacesOnly, setOwnWorkspacesOnly] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [isoTestResult, setIsoTestResult] = useState<string | null>(null);

  const load = async () => {
    try {
      const res = await apiRequest<{ users: UserAccount[] }>('/api/team');
      setUsers(res.users);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur chargement équipe');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await apiRequest('/api/team', {
        method: 'POST',
        body: JSON.stringify({
          name,
          email,
          role,
          passcode,
          assignedWorkspaceIds: role === 'lead' && ownWorkspacesOnly ? [] : selectedWs,
          ownWorkspacesOnly: role === 'lead' ? ownWorkspacesOnly : false,
        }),
      });
      setName('');
      setEmail('');
      setPasscode('');
      setSelectedWs([]);
      setOwnWorkspacesOnly(true);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur création membre');
    }
  };

  const toggleWorkspaceAssignment = async (user: UserAccount, wsId: string) => {
    const has = user.assignedWorkspaceIds.includes(wsId);
    const updated = has
      ? user.assignedWorkspaceIds.filter((id) => id !== wsId)
      : [...user.assignedWorkspaceIds, wsId];
    await apiRequest(`/api/team/${user.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ assignedWorkspaceIds: updated }),
    });
    await load();
  };

  const runCrossTenantSelfCheck = async () => {
    setIsoTestResult(null);
    // Attempt direct API access if currently impersonated or verify current user permissions
    try {
      await apiRequest('/api/workspaces/ws-santeplus');
      setIsoTestResult(
        currentUser.role === 'lead'
          ? 'Profil actuel = Lead (accès global autorisé). Basculez vers Amara Koné puis relancez le test ou naviguez pour constater le blocage 403.'
          : 'Accès autorisé à ws-santeplus pour ce profil.'
      );
    } catch (err) {
      setIsoTestResult(`Isolement vérifié : ${err instanceof Error ? err.message : '403 Forbidden'}`);
    }
  };

  return (
    <div className="p-6 lg:p-8 max-w-6xl mx-auto space-y-6">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Équipe uProtek & Cloisonnement RBAC
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Affectation nominative aux espaces clients. Un testeur ne voit et ne peut interroger que ses clients affectés.
          </p>
        </div>
        <button
          type="button"
          onClick={runCrossTenantSelfCheck}
          className="px-3.5 py-2 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
        >
          Tester l&apos;accès API inter-client
        </button>
      </div>

      {isoTestResult && (
        <div className="p-3 rounded-md border border-sky-500/40 bg-sky-500/10 text-xs text-sky-700 dark:text-sky-300">
          {isoTestResult}
        </div>
      )}

      {error && (
        <div role="alert" className="p-3 rounded-md border border-red-500/40 bg-red-500/10 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4" />
          <span>{error}</span>
        </div>
      )}

      <form
        onSubmit={handleCreate}
        className="p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-4"
      >
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Ajouter un membre de l&apos;équipe offensive / GRC
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            required
            placeholder="Nom complet"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
          />
          <input
            required
            type="email"
            placeholder="email@uprotek.internal"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
          />
          <select
            value={role}
            onChange={(e) => setRole(e.target.value as UserRole)}
            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
          >
            <option value="pentester">Pentester</option>
            <option value="reviewer">Relecteur / GRC</option>
            <option value="lead">Lead Red Team</option>
          </select>
          <input
            required
            type="password"
            minLength={6}
            placeholder="Mot de passe initial (6+)"
            value={passcode}
            onChange={(e) => setPasscode(e.target.value)}
            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
          />
        </div>
        {role === 'lead' && !currentUser.ownWorkspacesOnly && (
          <label className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={ownWorkspacesOnly}
              onChange={(e) => setOwnWorkspacesOnly(e.target.checked)}
            />
            <span>
              <strong>Console vide isolée (collaborateurs)</strong> — Ce Lead Admin démarre avec 0 espace
              client existant et ne voit que les espaces créés dans son propre bac à sable.
            </span>
          </label>
        )}
        {role !== 'lead' && (
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="text-slate-500">Espaces autorisés :</span>
            {workspaces.map((w) => (
              <label key={w.id} className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedWs.includes(w.id)}
                  onChange={(e) =>
                    setSelectedWs((prev) =>
                      e.target.checked ? [...prev, w.id] : prev.filter((id) => id !== w.id)
                    )
                  }
                />
                <span>{w.name}</span>
              </label>
            ))}
          </div>
        )}
        <button
          type="submit"
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>Créer le compte membre</span>
        </button>
      </form>

      <div className="border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto bg-white dark:bg-[#121721]">
        <table className="w-full min-w-[640px] text-left border-collapse text-sm">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
              <th className="py-2.5 px-4 font-medium">Membre</th>
              <th className="py-2.5 px-4 font-medium">Rôle</th>
              <th className="py-2.5 px-4 font-medium">Espaces clients affectés</th>
              <th className="py-2.5 px-4 font-medium text-right">Contrôle RBAC</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {users.map((u) => (
              <tr key={u.id}>
                <td className="py-3 px-4">
                  <p className="font-medium text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                    <UserCheck className="w-4 h-4 text-sky-500" />
                    {u.name}
                  </p>
                  <p className="text-xs font-mono text-slate-500">{u.email}</p>
                </td>
                <td className="py-3 px-4 text-xs font-mono">{u.role}</td>
                <td className="py-3 px-4">
                  {u.role === 'lead' ? (
                    u.ownWorkspacesOnly ? (
                      <span className="inline-flex items-center px-2 py-0.5 rounded bg-sky-500/10 border border-sky-500/30 text-[11px] font-medium text-sky-700 dark:text-sky-300">
                        Console vide isolée (collaborateurs · {u.assignedWorkspaceIds.length} espace(s))
                      </span>
                    ) : (
                      <span className="text-xs text-slate-500">Tous les espaces (Lead)</span>
                    )
                  ) : (
                    <div className="flex flex-wrap gap-2">
                      {workspaces.map((w) => {
                        const checked = u.assignedWorkspaceIds.includes(w.id);
                        return (
                          <label key={w.id} className="inline-flex items-center gap-1 text-xs cursor-pointer">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleWorkspaceAssignment(u, w.id)}
                            />
                            <span>{w.name}</span>
                          </label>
                        );
                      })}
                    </div>
                  )}
                </td>
                <td className="py-3 px-4 text-right">
                  {u.id !== currentUser.id && (
                    <button
                      type="button"
                      onClick={() => onImpersonate(u.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      <span>Simuler cette vue</span>
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
