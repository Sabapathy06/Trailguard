import React, { useCallback, useEffect, useState } from 'react';
import {
  createRestrictedFolderApi,
  deleteRestrictedFolderApi,
  fetchNotificationStatusApi,
  fetchRestrictedFolderHistoryApi,
  fetchRestrictedFoldersApi,
  sendTestNotificationApi,
  unlockRestrictedFolderApi,
  updateRestrictedFolderWritePasswordApi,
} from '../services/trailguardApi';
import {
  AlertEvent,
  AuthSession,
  NotificationChannelStatus,
  RestrictedFolder,
  RestrictedFolderHistoryEntry,
  SystemStatus,
  ToastNotice,
} from '../types/soc';
import { formatDisplayTimestamp } from '../utils/socAnalytics';

interface RestrictedFoldersViewProps {
  systemStatus: SystemStatus;
  authSession: AuthSession | null;
  authSupported: boolean;
  onOpenAuth: () => void;
  onInstantAlert: (alert: AlertEvent) => void;
  onRefreshAudit: () => Promise<void>;
  onNavigateAlerts: () => void;
  onToast: (message: string, tone?: ToastNotice['tone']) => void;
}

export const RestrictedFoldersView: React.FC<RestrictedFoldersViewProps> = ({
  systemStatus,
  authSession,
  authSupported,
  onOpenAuth,
  onInstantAlert,
  onRefreshAudit,
  onNavigateAlerts,
  onToast,
}) => {
  const isConnected = systemStatus.connectionState === 'connected';
  const canCreate =
    isConnected &&
    authSupported &&
    (authSession?.user.role === 'admin' || authSession?.user.role === 'analyst');
  const isAdmin = isConnected && authSupported && authSession?.user.role === 'admin';

  const [folders, setFolders] = useState<RestrictedFolder[]>([]);
  const [history, setHistory] = useState<RestrictedFolderHistoryEntry[]>([]);
  const [channels, setChannels] = useState<NotificationChannelStatus | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [unlockedFolderIds, setUnlockedFolderIds] = useState<Record<string, boolean>>({});
  const [showCreateForm, setShowCreateForm] = useState<boolean>(false);
  const [creating, setCreating] = useState<boolean>(false);
  const [newName, setNewName] = useState<string>('');
  const [newPath, setNewPath] = useState<string>('');
  const [newDescription, setNewDescription] = useState<string>('');
  const [newPassword, setNewPassword] = useState<string>('');
  const [newWritePassword, setNewWritePassword] = useState<string>('');
  const [newSeverity, setNewSeverity] = useState<'medium' | 'high' | 'critical'>('high');
  const [newNotifyPhone, setNewNotifyPhone] = useState<boolean>(true);

  const [unlockTarget, setUnlockTarget] = useState<RestrictedFolder | null>(null);
  const [unlockPassword, setUnlockPassword] = useState<string>('');
  const [unlockScope, setUnlockScope] = useState<'view' | 'write'>('view');
  const [unlocking, setUnlocking] = useState<boolean>(false);

  const [writePwTarget, setWritePwTarget] = useState<RestrictedFolder | null>(null);
  const [writePwDraft, setWritePwDraft] = useState<string>('');
  const [savingWritePw, setSavingWritePw] = useState<boolean>(false);
  const [lastAlertBanner, setLastAlertBanner] = useState<{
    folderName: string;
    message: string;
    alertId?: string;
    notificationSummary?: string | null;
  } | null>(null);
  const [testingNotify, setTestingNotify] = useState<boolean>(false);
  const [includeLockScreen, setIncludeLockScreen] = useState<boolean>(false);
  const [includeReadOnly, setIncludeReadOnly] = useState<boolean>(false);

  const loadData = useCallback(async () => {
    if (!isConnected) {
      setFolders([]);
      setHistory([]);
      setChannels(null);
      setLoadError(null);
      return;
    }
    setLoading(true);
    setLoadError(null);
    const [foldersRes, historyRes, notifyRes] = await Promise.all([
      fetchRestrictedFoldersApi(),
      fetchRestrictedFolderHistoryApi(),
      fetchNotificationStatusApi(),
    ]);
    if (foldersRes.error) {
      setLoadError(foldersRes.error);
    } else {
      setFolders(foldersRes.data);
    }
    if (!historyRes.error) {
      setHistory(historyRes.data);
    }
    if (notifyRes.data) {
      setChannels(notifyRes.data);
    }
    setLoading(false);
  }, [isConnected]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleCreateFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !newPath.trim() || newPassword.length < 4) {
      onToast('Enter folder name, path, and a password (at least 4 characters).', 'warning');
      return;
    }
    if (newWritePassword && newWritePassword.length < 4) {
      onToast('Write/edit password must be at least 4 characters (or leave empty).', 'warning');
      return;
    }
    setCreating(true);
    const res = await createRestrictedFolderApi({
      name: newName.trim(),
      folder_path: newPath.trim(),
      description: newDescription.trim() || undefined,
      password: newPassword,
      write_password: newWritePassword || undefined,
      severity_on_fail: newSeverity,
      notify_phone: newNotifyPhone,
    });
    setCreating(false);
    if (res.error || !res.data) {
      onToast(res.error ?? 'Could not create restricted folder.', 'warning');
      return;
    }
    setNewName('');
    setNewPath('');
    setNewDescription('');
    setNewPassword('');
    setNewWritePassword('');
    setShowCreateForm(false);
    onToast(`Protected folder "${res.data.name}" created.`, 'primary');
    await Promise.all([loadData(), onRefreshAudit()]);
  };

  const handleSaveWritePassword = async (e: React.FormEvent, clear = false) => {
    e.preventDefault();
    if (!writePwTarget) return;
    if (!clear && writePwDraft.length < 4) {
      onToast('Write/edit password must be at least 4 characters.', 'warning');
      return;
    }
    setSavingWritePw(true);
    const res = await updateRestrictedFolderWritePasswordApi(
      writePwTarget.folder_id,
      clear ? null : writePwDraft
    );
    setSavingWritePw(false);
    if (res.error || !res.data) {
      onToast(res.error ?? 'Could not update write password.', 'warning');
      return;
    }
    onToast(
      clear
        ? `Cleared separate write password for "${writePwTarget.name}".`
        : `Separate write password saved for "${writePwTarget.name}".`,
      'primary'
    );
    setWritePwDraft('');
    setWritePwTarget(null);
    await Promise.all([loadData(), onRefreshAudit()]);
  };

  const handleUnlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!unlockTarget || !unlockPassword) {
      return;
    }
    setUnlocking(true);
    const actor = authSession?.user.username || 'operator';
    const res = await unlockRestrictedFolderApi(
      unlockTarget.folder_id,
      unlockPassword,
      actor,
      unlockScope
    );
    setUnlocking(false);

    if (res.error || !res.data) {
      onToast(res.error ?? 'Unable to verify password right now.', 'warning');
      return;
    }

    const targetFolder = unlockTarget;
    const triedScope = unlockScope;
    setUnlockPassword('');
    setUnlockScope('view');
    setUnlockTarget(null);

    if (res.data.granted) {
      setLastAlertBanner(null);
      setUnlockedFolderIds((prev) => ({ ...prev, [targetFolder.folder_id]: true }));
      onToast(
        triedScope === 'write'
          ? `Write/edit access granted for "${targetFolder.name}". Logged in history only.`
          : `Unlocked "${targetFolder.name}". Recorded in history only (no alert).`,
        'primary'
      );
    } else {
      setUnlockedFolderIds((prev) => ({ ...prev, [targetFolder.folder_id]: false }));
      if (res.data.alert) {
        onInstantAlert(res.data.alert);
      }
      setLastAlertBanner({
        folderName: targetFolder.name,
        message: res.data.message,
        alertId: res.data.alert?.alert_id,
        notificationSummary: res.data.notification_summary,
      });
      onToast(
        triedScope === 'write'
          ? `WRONG WRITE PASSWORD on "${targetFolder.name}" — alert fired immediately!`
          : `WRONG PASSWORD on "${targetFolder.name}" — alert fired immediately!`,
        'critical'
      );
    }
    await Promise.all([loadData(), onRefreshAudit()]);
  };

  const handleLockFolder = (folderId: string) => {
    setUnlockedFolderIds((prev) => ({ ...prev, [folderId]: false }));
    onToast('Folder re-locked.', 'info');
  };

  const handleDeleteFolder = async (folder: RestrictedFolder) => {
    const res = await deleteRestrictedFolderApi(folder.folder_id);
    if (res.error) {
      onToast(res.error, 'warning');
      return;
    }
    setUnlockedFolderIds((prev) => {
      const next = { ...prev };
      delete next[folder.folder_id];
      return next;
    });
    onToast(`Removed restricted folder "${folder.name}".`, 'info');
    await Promise.all([loadData(), onRefreshAudit()]);
  };

  const handleTestNotification = async () => {
    if (!isAdmin) {
      onToast('Sign in as an Admin to send a test phone alert.', 'warning');
      onOpenAuth();
      return;
    }
    setTestingNotify(true);
    const res = await sendTestNotificationApi();
    setTestingNotify(false);
    if (res.error || !res.data) {
      onToast(res.error ?? 'Failed to test phone notifications.', 'warning');
      return;
    }
    onToast(res.data.summary, res.data.any_sent ? 'primary' : 'warning');
    await onRefreshAudit();
  };

  const totalGranted = history.filter((h) => h.outcome === 'GRANTED').length;
  const totalDenied = history.filter((h) => h.outcome === 'DENIED').length;

  return (
    <div className="flex flex-col gap-5 max-w-[1440px] mx-auto w-full">
      {/* Header Row */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-[18px] font-bold text-text-primary tracking-tight">
            Restricted Folders &amp; Instant Alerts
          </h2>
          <p className="text-[12px] text-text-muted mt-0.5">
            Correct password logs history only. Wrong password fires an immediate dashboard alert and sends WhatsApp/Gmail notifications.
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={() => void loadData()}
            disabled={!isConnected || loading}
            className="px-3 py-1.5 rounded-lg border border-border-subtle bg-surface-card hover:bg-surface-hover text-[12px] font-medium text-text-primary transition-colors disabled:opacity-50"
          >
            Refresh
          </button>
          <button
            type="button"
            onClick={() => void handleTestNotification()}
            disabled={!isConnected || testingNotify}
            className="px-3 py-1.5 rounded-lg border border-border-subtle bg-surface-card hover:bg-surface-hover text-[12px] font-medium text-text-primary transition-colors disabled:opacity-50"
          >
            {testingNotify ? 'Sending...' : 'Test Phone Alert'}
          </button>
          {canCreate ? (
            <button
              type="button"
              onClick={() => setShowCreateForm((prev) => !prev)}
              className="px-3 py-1.5 rounded-lg bg-primary hover:opacity-90 text-on-primary text-[12px] font-semibold transition-opacity flex items-center gap-1.5"
            >
              <span className="material-symbols-outlined text-[16px]">create_new_folder</span>
              <span>Add Restricted Folder</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={onOpenAuth}
              className="px-3 py-1.5 rounded-lg bg-primary hover:opacity-90 text-on-primary text-[12px] font-semibold transition-opacity"
            >
              Sign In to Manage
            </button>
          )}
        </div>
      </div>

      {/* Instant Wrong-Password Alert Banner */}
      {lastAlertBanner && (
        <div className="rounded-lg border border-severity-critical bg-severity-critical/10 px-4 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <span className="material-symbols-outlined text-severity-critical text-[20px] mt-0.5">
              gpp_bad
            </span>
            <div className="flex flex-col gap-0.5">
              <span className="text-[13px] font-semibold text-text-primary">
                Immediate Alert Fired — {lastAlertBanner.folderName}
              </span>
              <span className="font-mono text-[11px] text-text-secondary">
                {lastAlertBanner.message}
                {lastAlertBanner.notificationSummary
                  ? ` · Phone: ${lastAlertBanner.notificationSummary}`
                  : ''}
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onNavigateAlerts}
              className="px-3 py-1.5 rounded-lg bg-severity-critical text-white text-[11px] font-semibold hover:opacity-90"
            >
              View Live Alert
            </button>
            <button
              type="button"
              onClick={() => setLastAlertBanner(null)}
              className="px-2 py-1.5 rounded-lg border border-border-subtle text-[11px] text-text-secondary hover:bg-surface-hover"
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      {/* Backend Disconnected Notice */}
      {!isConnected && (
        <div className="rounded-xl border border-severity-medium/40 bg-surface-card p-5 text-[12px] text-text-secondary">
          Connect your TrailGuard FastAPI backend in Settings to manage restricted folders, verify passwords securely on the server, and send Gmail/WhatsApp alerts.
        </div>
      )}

      {/* Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="rounded-xl border border-border-subtle/70 bg-surface-card p-4">
          <div className="font-mono text-[10px] tracking-widest text-text-muted uppercase">
            Protected Folders
          </div>
          <div className="mt-1.5 text-[22px] font-bold text-text-primary font-mono">
            {folders.length}
          </div>
        </div>
        <div className="rounded-xl border border-border-subtle/70 bg-surface-card p-4">
          <div className="font-mono text-[10px] tracking-widest text-text-muted uppercase">
            Authorized Opens (History)
          </div>
          <div className="mt-1.5 text-[22px] font-bold text-status-operational font-mono">
            {totalGranted}
          </div>
        </div>
        <div className="rounded-xl border border-border-subtle/70 bg-surface-card p-4">
          <div className="font-mono text-[10px] tracking-widest text-text-muted uppercase">
            Wrong Passwords (Alerts)
          </div>
          <div className="mt-1.5 text-[22px] font-bold text-severity-critical font-mono">
            {totalDenied}
          </div>
        </div>
        <div className="rounded-xl border border-border-subtle/70 bg-surface-card p-4 flex flex-col justify-between">
          <div className="font-mono text-[10px] tracking-widest text-text-muted uppercase">
            Phone Alert Channels
          </div>
          <div className="mt-1.5 flex flex-col gap-1 font-mono text-[11px]">
            <div className="flex items-center justify-between gap-2">
              <span className="text-text-secondary">Gmail</span>
              <span
                className={
                  channels?.gmail.configured ? 'text-status-operational font-semibold' : 'text-text-muted'
                }
              >
                {channels?.gmail.configured
                  ? `READY (${channels.gmail.recipient ?? 'set'})`
                  : 'NOT SET'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-text-secondary">WhatsApp</span>
              <span
                className={
                  channels?.whatsapp.configured ? 'text-status-operational font-semibold' : 'text-text-muted'
                }
              >
                {channels?.whatsapp.configured
                  ? `READY (${channels.whatsapp.provider ?? 'set'})`
                  : 'NOT SET'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Create Restricted Folder Form */}
      {showCreateForm && canCreate && (
        <form
          onSubmit={(e) => void handleCreateFolder(e)}
          className="rounded-xl border border-border-subtle bg-surface-card p-5 grid grid-cols-1 md:grid-cols-2 gap-4"
        >
          <div className="md:col-span-2 flex items-center justify-between">
            <h3 className="text-[14px] font-semibold text-text-primary">
              Create Password-Protected Folder
            </h3>
            <button
              type="button"
              onClick={() => setShowCreateForm(false)}
              className="text-text-muted hover:text-text-primary text-[12px]"
            >
              Cancel
            </button>
          </div>
          <label className="flex flex-col gap-1 text-[12px]">
            <span className="text-text-secondary">Folder Name</span>
            <input
              type="text"
              required
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="e.g. Finance Keys Vault"
              className="rounded-lg border border-border-subtle bg-surface-container-low px-3 py-2 text-text-primary focus:outline-none focus:border-primary"
            />
          </label>
          <label className="flex flex-col gap-1 text-[12px]">
            <span className="text-text-secondary">Folder Path</span>
            <input
              type="text"
              required
              value={newPath}
              onChange={(e) => setNewPath(e.target.value)}
              placeholder="e.g. C:\Restricted\Finance or /srv/secrets"
              className="rounded-lg border border-border-subtle bg-surface-container-low px-3 py-2 font-mono text-[12px] text-text-primary focus:outline-none focus:border-primary"
            />
          </label>
          <label className="flex flex-col gap-1 text-[12px]">
            <span className="text-text-secondary">Folder Open Password (hashed server-side)</span>
            <input
              type="password"
              required
              minLength={4}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Minimum 4 characters"
              className="rounded-lg border border-border-subtle bg-surface-container-low px-3 py-2 text-text-primary focus:outline-none focus:border-primary"
            />
          </label>
          <label className="flex flex-col gap-1 text-[12px]">
            <span className="text-text-secondary">
              Write / Admin Password (optional — for Paste/Cut/Delete)
            </span>
            <input
              type="password"
              minLength={4}
              value={newWritePassword}
              onChange={(e) => setNewWritePassword(e.target.value)}
              placeholder="Leave empty to use same password"
              className="rounded-lg border border-border-subtle bg-surface-container-low px-3 py-2 text-text-primary focus:outline-none focus:border-primary"
            />
          </label>
          <label className="flex flex-col gap-1 text-[12px]">
            <span className="text-text-secondary">Alert Severity on Wrong Password</span>
            <select
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value as 'medium' | 'high' | 'critical')}
              className="rounded-lg border border-border-subtle bg-surface-container-low px-3 py-2 text-text-primary focus:outline-none focus:border-primary"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
            </select>
          </label>
          <label className="flex flex-col gap-1 text-[12px] md:col-span-2">
            <span className="text-text-secondary">Description (optional)</span>
            <input
              type="text"
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder="What this restricted folder protects"
              className="rounded-lg border border-border-subtle bg-surface-container-low px-3 py-2 text-text-primary focus:outline-none focus:border-primary"
            />
          </label>
          <label className="flex items-center gap-2 text-[12px] text-text-secondary md:col-span-2 cursor-pointer">
            <input
              type="checkbox"
              checked={newNotifyPhone}
              onChange={(e) => setNewNotifyPhone(e.target.checked)}
              className="accent-primary"
            />
            <span>Send immediate WhatsApp / Gmail alert on wrong password</span>
          </label>
          <div className="md:col-span-2 flex justify-end gap-2">
            <button
              type="submit"
              disabled={creating}
              className="px-4 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:opacity-90 disabled:opacity-50"
            >
              {creating ? 'Saving...' : 'Save Protected Folder'}
            </button>
          </div>
        </form>
      )}

      {/* Load Error */}
      {loadError && (
        <div className="rounded-lg border border-severity-high/50 bg-severity-high/10 px-4 py-3 text-[12px] text-text-primary">
          {loadError}
        </div>
      )}

      {/* Folders Grid */}
      <section className="flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <h3 className="text-[13px] font-semibold text-text-primary uppercase tracking-wider font-mono">
            Protected Folders
          </h3>
          {folders.length > 0 && (
            <div className="flex flex-wrap items-center gap-4">
              <label className="flex items-center gap-2 font-mono text-[11px] text-text-muted cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={includeReadOnly}
                  onChange={(e) => setIncludeReadOnly(e.target.checked)}
                  className="accent-primary"
                />
                <span>Open Read-Only (blocks Paste/Cut/Delete)</span>
              </label>
              <label className="flex items-center gap-2 font-mono text-[11px] text-text-muted cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={includeLockScreen}
                  onChange={(e) => setIncludeLockScreen(e.target.checked)}
                  className="accent-primary"
                />
                <span>Include PC screen lock (Win+L)</span>
              </label>
            </div>
          )}
        </div>

        {folders.length === 0 ? (
          <div className="rounded-xl border border-border-subtle/70 bg-surface-card p-8 text-center text-[12px] text-text-muted">
            {isConnected
              ? 'No restricted folders configured yet. Add one above to require a password and log access history.'
              : 'Backend offline — no folders loaded.'}
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {folders.map((folder) => {
              const isUnlocked = Boolean(unlockedFolderIds[folder.folder_id]);
              return (
                <div
                  key={folder.folder_id}
                  className="rounded-xl border border-border-subtle/70 bg-surface-card p-4 flex flex-col justify-between gap-4"
                >
                  <div className="flex flex-col gap-2">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className={`material-symbols-outlined text-[20px] ${
                            isUnlocked ? 'text-status-operational' : 'text-primary'
                          }`}
                        >
                          {isUnlocked ? 'lock_open' : 'lock'}
                        </span>
                        <h4 className="text-[14px] font-semibold text-text-primary truncate">
                          {folder.name}
                        </h4>
                      </div>
                      <span
                        className={`font-mono text-[10px] font-semibold px-2 py-0.5 rounded uppercase ${
                          folder.severity_on_fail === 'critical'
                            ? 'bg-severity-critical/15 text-severity-critical'
                            : folder.severity_on_fail === 'high'
                              ? 'bg-severity-high/15 text-severity-high'
                              : 'bg-severity-medium/15 text-severity-medium'
                        }`}
                      >
                        {folder.severity_on_fail}
                      </span>
                    </div>

                    <div className="font-mono text-[11px] text-text-secondary break-all bg-surface-container-low rounded px-2.5 py-1.5">
                      {folder.folder_path}
                    </div>
                    {folder.description && (
                      <p className="text-[12px] text-text-muted">{folder.description}</p>
                    )}

                    <div className="flex items-center justify-between text-[11px] font-mono text-text-muted pt-1">
                      <span>ID: {folder.folder_id}</span>
                      <span>
                        {folder.notify_phone ? 'Phone alerts ON' : 'Phone alerts OFF'}
                      </span>
                    </div>
                    <div className="flex items-center justify-between text-[11px] font-mono">
                      <span
                        className={
                          folder.has_separate_write_password
                            ? 'text-primary'
                            : 'text-text-muted'
                        }
                      >
                        {folder.has_separate_write_password
                          ? 'Separate write PW set'
                          : 'Single PW (view & write)'}
                      </span>
                      {canCreate && (
                        <button
                          type="button"
                          onClick={() => {
                            setWritePwTarget(folder);
                            setWritePwDraft('');
                          }}
                          className="text-primary hover:underline text-[11px]"
                        >
                          {folder.has_separate_write_password ? 'Change write PW' : 'Set write PW'}
                        </button>
                      )}
                    </div>
                    <div className="flex items-center gap-4 text-[11px] font-mono pt-1">
                      <span className="text-status-operational">
                        {folder.granted_count} granted
                      </span>
                      <span className="text-severity-critical">
                        {folder.denied_count} wrong pw
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 pt-2 border-t border-border-subtle/50">
                    {isUnlocked ? (
                      <button
                        type="button"
                        onClick={() => handleLockFolder(folder.folder_id)}
                        className="flex-1 px-3 py-1.5 rounded-lg border border-status-operational/50 text-status-operational text-[12px] font-semibold hover:bg-status-operational/10"
                      >
                        Unlocked · Re-lock
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => {
                          setUnlockTarget(folder);
                          setUnlockPassword('');
                          setUnlockScope('view');
                        }}
                        className="flex-1 px-3 py-1.5 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:opacity-90"
                      >
                        Enter Password
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        const baseUrl =
                          systemStatus.apiBaseUrl && systemStatus.apiBaseUrl.startsWith('http')
                            ? systemStatus.apiBaseUrl.replace(/\/+$/, '')
                            : 'https://trailguard-fastapi-soc.onrender.com';
                        const safePath = folder.folder_path.replace(/"/g, '\\"');
                        const extraFlags = `${includeReadOnly ? ' --read-only' : ''}${includeLockScreen ? ' --lock-screen' : ''}`;
                        const cmd = `python3 backend/forwarders/restricted_folder_guard.py ${folder.folder_id} --api-url "${baseUrl}" --folder-path "${safePath}" --lock --install-shortcut${extraFlags}`;
                        void navigator.clipboard?.writeText(cmd).then(
                          () =>
                            onToast(
                              extraFlags
                                ? 'Copied folder guard command with selected protection options.'
                                : 'Copied lock + password-popup shortcut command. Paste it once in your PC terminal.',
                              'primary'
                            ),
                          () => onToast(cmd, 'info')
                        );
                      }}
                      className="px-2.5 py-1.5 rounded-lg border border-border-subtle text-text-muted hover:text-text-primary hover:bg-surface-hover transition-colors"
                      title="Copy command to lock folder on your PC & create password popup shortcut"
                    >
                      <span className="material-symbols-outlined text-[16px] block">
                        terminal
                      </span>
                    </button>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => void handleDeleteFolder(folder)}
                        className="px-2.5 py-1.5 rounded-lg border border-border-subtle text-text-muted hover:text-severity-critical hover:border-severity-critical/50 transition-colors"
                        title="Remove restricted folder"
                      >
                        <span className="material-symbols-outlined text-[16px] block">
                          delete
                        </span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Access History Table */}
      <section className="rounded-xl border border-border-subtle/70 bg-surface-card overflow-hidden">
        <div className="px-4 py-3 border-b border-border-subtle/60 flex items-center justify-between">
          <h3 className="text-[13px] font-semibold text-text-primary uppercase tracking-wider font-mono">
            Access History
          </h3>
          <span className="font-mono text-[11px] text-text-muted">
            {history.length} entries
          </span>
        </div>
        {history.length === 0 ? (
          <div className="p-6 text-center text-[12px] text-text-muted">
            No access attempts logged yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border-subtle/60 bg-surface-container-low/60 font-mono text-[10px] uppercase tracking-wider text-text-muted">
                  <th className="px-4 py-2.5">Time</th>
                  <th className="px-4 py-2.5">Folder</th>
                  <th className="px-4 py-2.5">Actor / IP</th>
                  <th className="px-4 py-2.5">Outcome</th>
                  <th className="px-4 py-2.5">Alert / Phone</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle/40 text-[12px]">
                {history.map((entry) => (
                  <tr key={entry.access_id} className="hover:bg-surface-hover/50">
                    <td className="px-4 py-2.5 font-mono text-[11px] text-text-secondary whitespace-nowrap">
                      {formatDisplayTimestamp(entry.accessed_at)}
                    </td>
                    <td className="px-4 py-2.5 font-medium text-text-primary">
                      {entry.folder_name}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-text-secondary">
                      {entry.actor}
                      {entry.source_ip ? ` · ${entry.source_ip}` : ''}
                    </td>
                    <td className="px-4 py-2.5">
                      {entry.outcome === 'GRANTED' ? (
                        <span className="font-mono text-[10px] font-semibold text-status-operational bg-status-operational/15 px-2 py-0.5 rounded">
                          GRANTED (HISTORY)
                        </span>
                      ) : (
                        <span className="font-mono text-[10px] font-semibold text-severity-critical bg-severity-critical/15 px-2 py-0.5 rounded">
                          WRONG PASSWORD
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-text-muted">
                      {entry.outcome === 'GRANTED' ? (
                        'No alert triggered'
                      ) : (
                        <span>
                          {entry.alert_id ?? 'Alert fired'}
                          {entry.notification_summary ? ` · ${entry.notification_summary}` : ''}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Server Setup Info (No Secret Inputs in UI) */}
      <div className="rounded-xl border border-border-subtle/70 bg-surface-card p-4 text-[12px] text-text-secondary flex flex-col gap-1.5">
        <span className="font-semibold text-text-primary">
          Phone Alert Delivery (Configured via Render Environment Variables)
        </span>
        <span className="text-text-muted">
          Set <code className="font-mono text-text-primary">GMAIL_SMTP_USER</code>,{' '}
          <code className="font-mono text-text-primary">GMAIL_APP_PASSWORD</code>, and{' '}
          <code className="font-mono text-text-primary">ALERT_EMAIL_TO</code> for Gmail alerts — and/or{' '}
          <code className="font-mono text-text-primary">WHATSAPP_CLOUD_TOKEN</code>,{' '}
          <code className="font-mono text-text-primary">WHATSAPP_PHONE_NUMBER_ID</code>, and{' '}
          <code className="font-mono text-text-primary">ALERT_WHATSAPP_TO</code> for Meta WhatsApp Cloud API alerts. Optionally customize alert text with{' '}
          <code className="font-mono text-text-primary">ALERT_CUSTOM_TITLE</code> and{' '}
          <code className="font-mono text-text-primary">ALERT_CUSTOM_MESSAGE</code> (placeholders:{' '}
          <code className="font-mono">{'{folder_name}'}</code>,{' '}
          <code className="font-mono">{'{folder_path}'}</code>,{' '}
          <code className="font-mono">{'{actor}'}</code>,{' '}
          <code className="font-mono">{'{source_ip}'}</code>,{' '}
          <code className="font-mono">{'{severity}'}</code>,{' '}
          <code className="font-mono">{'{alert_id}'}</code>). Secrets are never entered or stored in the browser.
        </span>
      </div>

      {/* Password Unlock Modal */}
      {unlockTarget && (
        <div className="fixed inset-0 z-50 bg-black/65 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={(e) => void handleUnlockSubmit(e)}
            className="w-full max-w-md rounded-xl border border-border-subtle bg-surface-card p-5 shadow-2xl flex flex-col gap-4"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-primary text-[22px]">lock</span>
                <div>
                  <h3 className="text-[15px] font-bold text-text-primary">
                    {unlockTarget.name}
                  </h3>
                  <p className="font-mono text-[11px] text-text-muted break-all">
                    {unlockTarget.folder_path}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setUnlockTarget(null)}
                className="text-text-muted hover:text-text-primary"
                aria-label="Close password modal"
              >
                <span className="material-symbols-outlined text-[20px]">close</span>
              </button>
            </div>

            <p className="text-[12px] text-text-muted">
              Entering the correct password logs history only. Entering a wrong password immediately alerts the TrailGuard dashboard and notifies your phone.
            </p>

            {unlockTarget.has_separate_write_password && (
              <div className="grid grid-cols-2 gap-2 text-[12px]">
                <button
                  type="button"
                  onClick={() => setUnlockScope('view')}
                  className={`py-1.5 rounded-lg border font-medium ${
                    unlockScope === 'view'
                      ? 'border-primary bg-primary/15 text-primary'
                      : 'border-border-subtle text-text-secondary hover:bg-surface-hover'
                  }`}
                >
                  Open (View PW)
                </button>
                <button
                  type="button"
                  onClick={() => setUnlockScope('write')}
                  className={`py-1.5 rounded-lg border font-medium ${
                    unlockScope === 'write'
                      ? 'border-primary bg-primary/15 text-primary'
                      : 'border-border-subtle text-text-secondary hover:bg-surface-hover'
                  }`}
                >
                  Write / Edit PW
                </button>
              </div>
            )}

            <input
              type="password"
              autoFocus
              required
              value={unlockPassword}
              onChange={(e) => setUnlockPassword(e.target.value)}
              placeholder={
                unlockScope === 'write'
                  ? 'Enter write / admin password'
                  : 'Enter folder password'
              }
              className="w-full rounded-lg border border-border-subtle bg-surface-container-low px-3 py-2.5 text-[13px] text-text-primary focus:outline-none focus:border-primary"
            />

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setUnlockTarget(null)}
                className="px-3 py-2 rounded-lg border border-border-subtle text-[12px] text-text-secondary hover:bg-surface-hover"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={unlocking || !unlockPassword}
                className="px-4 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:opacity-90 disabled:opacity-50"
              >
                {unlocking ? 'Checking...' : 'Verify & Unlock'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Set / Update Separate Write Password Modal */}
      {writePwTarget && (
        <div className="fixed inset-0 z-50 bg-black/65 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={(e) => void handleSaveWritePassword(e, false)}
            className="w-full max-w-md rounded-xl border border-border-subtle bg-surface-card p-5 shadow-2xl flex flex-col gap-4"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-[15px] font-bold text-text-primary">
                  Write / Edit Password — {writePwTarget.name}
                </h3>
                <p className="text-[11px] text-text-muted mt-0.5">
                  Separate password required to unlock Paste, Cut, Rename, and Delete in Read-Only mode. Stored hashed on the server.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setWritePwTarget(null)}
                className="text-text-muted hover:text-text-primary"
                aria-label="Close write password modal"
              >
                <span className="material-symbols-outlined text-[20px]">close</span>
              </button>
            </div>

            <input
              type="password"
              autoFocus
              required
              minLength={4}
              value={writePwDraft}
              onChange={(e) => setWritePwDraft(e.target.value)}
              placeholder="New write / admin password (min 4 chars)"
              className="w-full rounded-lg border border-border-subtle bg-surface-container-low px-3 py-2.5 text-[13px] text-text-primary focus:outline-none focus:border-primary"
            />

            <div className="flex items-center justify-between gap-2">
              {writePwTarget.has_separate_write_password ? (
                <button
                  type="button"
                  disabled={savingWritePw}
                  onClick={(e) => void handleSaveWritePassword(e, true)}
                  className="px-3 py-2 rounded-lg border border-severity-high/50 text-severity-high text-[12px] hover:bg-severity-high/10 disabled:opacity-50"
                >
                  Clear Separate PW
                </button>
              ) : (
                <span />
              )}
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setWritePwTarget(null)}
                  className="px-3 py-2 rounded-lg border border-border-subtle text-[12px] text-text-secondary hover:bg-surface-hover"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingWritePw || writePwDraft.length < 4}
                  className="px-4 py-2 rounded-lg bg-primary text-on-primary text-[12px] font-semibold hover:opacity-90 disabled:opacity-50"
                >
                  {savingWritePw ? 'Saving...' : 'Save Write PW'}
                </button>
              </div>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
