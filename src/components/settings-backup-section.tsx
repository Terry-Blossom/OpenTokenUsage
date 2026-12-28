import { useEffect, useRef, useState } from "react"
import { invoke } from "@tauri-apps/api/core"
import { relaunch } from "@tauri-apps/plugin-process"
import { SettingsSection } from "@/components/settings-section"
import { t, type MessageKey } from "@/lib/i18n"
import { buildSettingsBackup, resetAllSettings, restoreSettingsBackup } from "@/lib/settings-backup"
import { cn } from "@/lib/utils"

interface ExportSyncResult {
  path: string
  exportedCount: number
  skippedRotatingCount: number
}

interface ImportSyncResult {
  importedCount: number
  appliedEnvCount: number
  storedOnlyCount: number
  skippedRotatingCount: number
}

interface SyncedCredentialsStatus {
  count: number
  appliedEnvCount: number
}

type SyncStatus =
  | { text: string; isError?: false }
  | { text: string; isError: true }

/** Preferences to a file in Downloads and back (`settings_backup.rs`); encrypted credential sync lives below. */
export function SettingsBackupSection() {
  const [status, setStatus] = useState<{ saved: string } | { error: MessageKey } | null>(null)
  // Reset asks once more before it wipes anything.
  const [confirmReset, setConfirmReset] = useState(false)
  const fileInput = useRef<HTMLInputElement>(null)

  const [vaultStatus, setVaultStatus] = useState<SyncedCredentialsStatus | null>(null)
  const [confirmClearSync, setConfirmClearSync] = useState(false)
  const [passphrase, setPassphrase] = useState("")
  const [confirmPassphrase, setConfirmPassphrase] = useState("")
  const [includeRotating, setIncludeRotating] = useState(false)
  const [syncBusy, setSyncBusy] = useState(false)
  const [syncStatus, setSyncStatus] = useState<SyncStatus | null>(null)
  const syncFileInput = useRef<HTMLInputElement>(null)

  const refreshVaultStatus = async () => {
    try {
      setVaultStatus(await invoke<SyncedCredentialsStatus>("synced_credentials_status"))
    } catch {
      // Non-fatal in preview/test environments without backend status command.
    }
  }

  useEffect(() => {
    void refreshVaultStatus()
  }, [])

  const resetAll = async () => {
    setStatus(null)
    try {
      await resetAllSettings()
      await relaunch()
    } catch (error) {
      console.error("Failed to reset settings:", error)
      setStatus({ error: "settings.backup.resetError" })
      setConfirmReset(false)
    }
  }
  const exportSettings = async () => {
    setStatus(null)
    try {
      setStatus({ saved: await invoke<string>("export_settings", { json: await buildSettingsBackup() }) })
    } catch (error) {
      console.error("Failed to export settings:", error)
      setStatus({ error: "settings.backup.exportError" })
    }
  }
  const importSettings = async (file: File) => {
    setStatus(null)
    try {
      const result = await restoreSettingsBackup(await file.text())
      if (!result.ok) {
        setStatus({ error: "settings.backup.notBackup" })
        return
      }
      // Every setting is checked and applied as the app starts.
      await relaunch()
    } catch (error) {
      console.error("Failed to import settings:", error)
      setStatus({ error: "settings.backup.importError" })
    }
  }

  const clearPassphrases = () => {
    setPassphrase("")
    setConfirmPassphrase("")
  }

  const exportCredentialSync = async () => {
    setSyncStatus(null)
    if ([...passphrase].length < 8) {
      setSyncStatus({ text: t("settings.sync.passphraseShort"), isError: true })
      clearPassphrases()
      return
    }
    if (passphrase !== confirmPassphrase) {
      setSyncStatus({ text: t("settings.sync.passphraseMismatch"), isError: true })
      clearPassphrases()
      return
    }
    setSyncBusy(true)
    try {
      const result = await invoke<ExportSyncResult>("export_credential_sync", {
        passphrase,
        includeRotatingTokens: includeRotating,
      })
      const text =
        result.skippedRotatingCount > 0
          ? t("settings.sync.exportedSkipped", {
              count: String(result.exportedCount),
              skipped: String(result.skippedRotatingCount),
              path: result.path,
            })
          : t("settings.sync.exported", {
              count: String(result.exportedCount),
              path: result.path,
            })
      setSyncStatus({ text })
    } catch {
      setSyncStatus({ text: t("settings.sync.exportError"), isError: true })
    } finally {
      clearPassphrases()
      setSyncBusy(false)
    }
  }

  const importCredentialSync = async (file: File) => {
    setSyncStatus(null)
    if ([...passphrase].length < 8) {
      setSyncStatus({ text: t("settings.sync.passphraseShort"), isError: true })
      clearPassphrases()
      return
    }
    setSyncBusy(true)
    try {
      const json = await file.text()
      const result = await invoke<ImportSyncResult>("import_credential_sync", {
        json,
        passphrase,
        includeRotatingTokens: includeRotating,
      })
      const text =
        result.skippedRotatingCount > 0
          ? t("settings.sync.importedSkipped", {
              count: String(result.importedCount),
              applied: String(result.appliedEnvCount),
              stored: String(result.storedOnlyCount),
              skipped: String(result.skippedRotatingCount),
            })
          : t("settings.sync.imported", {
              count: String(result.importedCount),
              applied: String(result.appliedEnvCount),
              stored: String(result.storedOnlyCount),
            })
      setSyncStatus({ text })
      await refreshVaultStatus()
    } catch {
      setSyncStatus({ text: t("settings.sync.importError"), isError: true })
    } finally {
      clearPassphrases()
      setSyncBusy(false)
    }
  }

  const clearSyncedCredentials = async () => {
    setSyncStatus(null)
    setSyncBusy(true)
    try {
      await invoke("clear_synced_credentials")
      setConfirmClearSync(false)
      setVaultStatus({ count: 0, appliedEnvCount: 0 })
      setSyncStatus({ text: t("settings.sync.cleared") })
    } catch {
      setSyncStatus({ text: t("settings.sync.clearError"), isError: true })
    } finally {
      setSyncBusy(false)
    }
  }

  return (
    <SettingsSection title={t("settings.backup.title")} description={t("settings.backup.desc")}>
      <div className="flex gap-2">
        <button type="button" className="fluent-control px-3" onClick={() => void exportSettings()}>
          {t("settings.backup.export")}
        </button>
        <button type="button" className="fluent-control px-3" onClick={() => fileInput.current?.click()}>
          {t("settings.backup.import")}
        </button>
        <input
          ref={fileInput}
          type="file"
          accept="application/json,.json"
          aria-label={t("settings.backup.import")}
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0]
            e.target.value = ""
            if (file) void importSettings(file)
          }}
        />
      </div>
      {status && (
        <p className={cn("mt-1.5 break-all text-xs", "error" in status ? "text-destructive" : "text-muted-foreground")}>
          {"error" in status ? t(status.error) : t("settings.backup.saved", { path: status.saved })}
        </p>
      )}
      <div className="mt-3 border-t border-surface-stroke pt-3">
        <p className="mb-2 text-xs text-muted-foreground">{t("settings.backup.resetHint")}</p>
        {confirmReset ? (
          <div className="flex gap-2">
            <button type="button" className="fluent-control px-3 text-destructive" onClick={() => void resetAll()}>
              {t("settings.backup.resetConfirm")}
            </button>
            <button type="button" className="fluent-control px-3" onClick={() => setConfirmReset(false)}>
              {t("settings.backup.resetCancel")}
            </button>
          </div>
        ) : (
          <button type="button" className="fluent-control px-3" onClick={() => setConfirmReset(true)}>
            {t("settings.backup.reset")}
          </button>
        )}
      </div>

      <div className="mt-3 border-t border-surface-stroke pt-3">
        <p className="text-xs font-medium">{t("settings.sync.title")}</p>
        <p className="mt-0.5 text-xs text-muted-foreground">{t("settings.sync.desc")}</p>

        {vaultStatus && vaultStatus.count > 0 && (
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
            <span className="text-muted-foreground">
              {t("settings.sync.savedCount", { count: String(vaultStatus.count) })}
            </span>
            {confirmClearSync ? (
              <>
                <button
                  type="button"
                  className="fluent-control px-2.5 text-destructive"
                  disabled={syncBusy}
                  onClick={() => void clearSyncedCredentials()}
                >
                  {t("settings.sync.clearConfirm")}
                </button>
                <button
                  type="button"
                  className="fluent-control px-2.5"
                  disabled={syncBusy}
                  onClick={() => setConfirmClearSync(false)}
                >
                  {t("settings.sync.clearCancel")}
                </button>
              </>
            ) : (
              <button
                type="button"
                className="fluent-control px-2.5"
                disabled={syncBusy}
                onClick={() => setConfirmClearSync(true)}
              >
                {t("settings.sync.clear")}
              </button>
            )}
          </div>
        )}

        <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
          <input
            type="password"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            autoComplete="new-password"
            placeholder={t("settings.sync.passphrase")}
            aria-label={t("settings.sync.passphrase")}
            className="fluent-control w-full px-2.5 text-xs"
            disabled={syncBusy}
          />
          <input
            type="password"
            value={confirmPassphrase}
            onChange={(e) => setConfirmPassphrase(e.target.value)}
            autoComplete="new-password"
            placeholder={t("settings.sync.confirmPassphrase")}
            aria-label={t("settings.sync.confirmPassphrase")}
            className="fluent-control w-full px-2.5 text-xs"
            disabled={syncBusy}
          />
        </div>

        <label className="mt-2 flex items-start gap-2 text-xs">
          <input
            type="checkbox"
            className="mt-0.5"
            checked={includeRotating}
            onChange={(e) => setIncludeRotating(e.target.checked)}
            disabled={syncBusy}
          />
          <span>
            <span className="block">{t("settings.sync.includeRotating")}</span>
            <span className="block text-muted-foreground">{t("settings.sync.rotatingHint")}</span>
          </span>
        </label>

        <div className="mt-2 flex gap-2">
          <button
            type="button"
            className="fluent-control px-3"
            disabled={syncBusy}
            onClick={() => void exportCredentialSync()}
          >
            {t("settings.sync.export")}
          </button>
          <button
            type="button"
            className="fluent-control px-3"
            disabled={syncBusy}
            onClick={() => {
              setSyncStatus(null)
              if ([...passphrase].length < 8) {
                setSyncStatus({ text: t("settings.sync.passphraseShort"), isError: true })
                clearPassphrases()
                return
              }
              syncFileInput.current?.click()
            }}
          >
            {t("settings.sync.import")}
          </button>
          <input
            ref={syncFileInput}
            type="file"
            accept=".otubak,.json,application/json,application/octet-stream"
            aria-label={t("settings.sync.import")}
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0]
              e.target.value = ""
              if (file) void importCredentialSync(file)
            }}
          />
        </div>

        {syncStatus && (
          <p className={cn("mt-1.5 break-all text-xs", syncStatus.isError ? "text-destructive" : "text-muted-foreground")}>
            {syncStatus.text}
          </p>
        )}
      </div>
    </SettingsSection>
  )
}
