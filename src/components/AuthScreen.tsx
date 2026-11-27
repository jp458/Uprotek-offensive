import { useState, type FormEvent } from 'react';
import { Lock, ShieldAlert, ShieldCheck, UserPlus } from 'lucide-react';
import { apiRequest, setAuthToken } from '../api/client';
import type { UserAccount } from '../types';

interface AuthScreenProps {
  bootstrapRequired: boolean;
  envPasscodeConfigured: boolean;
  collabBootstrapRequired?: boolean;
  collabEnvConfigured?: boolean;
  defaultCollabEmail?: string;
  onAuthenticated: (user: UserAccount, token: string) => void;
}

export function AuthScreen({
  bootstrapRequired,
  envPasscodeConfigured,
  collabBootstrapRequired = false,
  collabEnvConfigured = false,
  defaultCollabEmail = 'collab@uprotek.internal',
  onAuthenticated,
}: AuthScreenProps) {
  const [mode, setMode] = useState<'login' | 'collab_setup'>('login');
  const [name, setName] = useState('Jean-Philippe Koudougnon');
  const [email, setEmail] = useState('lead@uprotek.internal');
  const [passcode, setPasscode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const isCollabSetup = !bootstrapRequired && mode === 'collab_setup';
  const showNameField = bootstrapRequired || isCollabSetup;

  const switchMode = (nextMode: 'login' | 'collab_setup') => {
    setError(null);
    setPasscode('');
    setMode(nextMode);
    if (nextMode === 'collab_setup') {
      setName('Collaborateur Test');
      setEmail(defaultCollabEmail);
    } else {
      setEmail('lead@uprotek.internal');
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const endpoint = bootstrapRequired
        ? '/api/auth/bootstrap'
        : isCollabSetup
          ? '/api/auth/bootstrap-collab'
          : '/api/auth/login';
      const payload = showNameField ? { name, email, passcode } : { email, passcode };
      const res = await apiRequest<{ token: string; user: UserAccount }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setAuthToken(res.token);
      onAuthenticated(res.user, res.token);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Échec de connexion');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-100 dark:bg-[#0B0E14] px-4 py-12">
      <div className="w-full max-w-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] rounded-lg p-8">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-9 h-9 rounded-md bg-sky-500/10 border border-sky-500/30 flex items-center justify-center text-sky-600 dark:text-sky-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              uProtek Offensive
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Console interne · Accès équipe habilitée uniquement
            </p>
          </div>
        </div>

        <div className="mb-6 pb-5 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 mb-1">
            {bootstrapRequired
              ? 'Initialisation du responsable de mission'
              : isCollabSetup
                ? '2e accès Admin · Console vide collaborateurs'
                : 'Connexion opérateur uProtek'}
          </h2>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            {bootstrapRequired
              ? 'Premier démarrage détecté : définissez le compte Lead Admin pour déverrouiller les espaces clients cloisonnés et la gestion RBAC.'
              : isCollabSetup
                ? 'Créez un second accès Admin isolé démarrant avec 0 espace client, 0 mission et 0 constat pour faire tester la plateforme par vos collaborateurs.'
                : envPasscodeConfigured
                  ? 'Authentification via le code administrateur configuré ou votre compte nominatif.'
                  : 'Saisissez votre email professionnel et votre code secret personnel.'}
          </p>
          {!bootstrapRequired && !isCollabSetup && collabEnvConfigured && (
            <p className="mt-2 text-[11px] text-sky-700 dark:text-sky-300 bg-sky-500/10 border border-sky-500/25 rounded px-2.5 py-1.5">
              2e accès Admin (console vide collaborateurs) actif via{' '}
              <span className="font-mono font-medium">{defaultCollabEmail}</span>.
            </p>
          )}
        </div>

        {error && (
          <div
            role="alert"
            className="mb-4 flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2.5 text-xs text-red-700 dark:text-red-300"
          >
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          {showNameField && (
            <div>
              <label
                htmlFor="auth-name"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                {isCollabSetup ? 'Nom du compte collaborateur' : 'Nom complet du Lead'}
              </label>
              <input
                id="auth-name"
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
            </div>
          )}

          <div>
            <label
              htmlFor="auth-email"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              {isCollabSetup ? 'Email du 2e accès Admin' : 'Email professionnel'}
            </label>
            <input
              id="auth-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="prenom.nom@uprotek.internal"
              className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>

          <div>
            <label
              htmlFor="auth-passcode"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              {bootstrapRequired
                ? 'Créer le code secret Lead (6+ caractères)'
                : isCollabSetup
                  ? 'Créer le code secret collaborateur (6+ caractères)'
                  : 'Code secret / Mot de passe'}
            </label>
            <div className="relative">
              <input
                id="auth-passcode"
                type="password"
                required
                minLength={6}
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                placeholder="••••••••"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
              <Lock className="w-4 h-4 text-slate-400 absolute right-3 top-2.5 pointer-events-none" />
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 px-4 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium transition-colors disabled:opacity-50"
          >
            {submitting
              ? 'Vérification...'
              : bootstrapRequired
                ? 'Initialiser la plateforme uProtek'
                : isCollabSetup
                  ? 'Créer et ouvrir la console vide'
                  : 'Ouvrir la session sécurisée'}
          </button>
        </form>

        {!bootstrapRequired && collabBootstrapRequired && (
          <div className="mt-4 pt-4 border-t border-slate-200 dark:border-slate-800">
            {mode === 'login' ? (
              <button
                type="button"
                onClick={() => switchMode('collab_setup')}
                className="w-full inline-flex items-center justify-center gap-2 py-2 px-3 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
              >
                <UserPlus className="w-3.5 h-3.5 text-sky-500" />
                <span>Activer le 2e accès Admin (console vide collaborateurs)</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => switchMode('login')}
                className="w-full py-2 px-3 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
              >
                Retour à la connexion standard
              </button>
            )}
          </div>
        )}

        <div className="mt-6 pt-4 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 dark:text-slate-400 space-y-1">
          <p>Cloisonnement strict activé · Chiffrement AES-256-GCM par espace client</p>
          <p>Chaque action est horodatée dans un journal d&apos;audit chaîné SHA-256.</p>
        </div>
      </div>
    </div>
  );
}
