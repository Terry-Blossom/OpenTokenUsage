import { useEffect, useState } from "react"
import { invoke, isTauri } from "@tauri-apps/api/core"
import { SettingsSection } from "@/components/settings-section"
import { t } from "@/lib/i18n"

export type AntigravityOAuthConfig = {
  clientId: string
  clientSecret: string
}

export function AntigravityOAuthSection() {
  const [loaded, setLoaded] = useState(false)
  const [clientId, setClientId] = useState("")
  const [clientSecret, setClientSecret] = useState("")
  const [showSecret, setShowSecret] = useState(false)
  const [hasTokens, setHasTokens] = useState(false)
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState<{ kind: "ok" | "err"; text: string } | null>(null)

  useEffect(() => {
    if (!isTauri()) return
    Promise.all([
      invoke<AntigravityOAuthConfig>("get_antigravity_oauth_config"),
      invoke<boolean>("has_antigravity_oauth_tokens"),
    ])
      .then(([cfg, tokens]) => {
        setClientId(cfg?.clientId ?? "")
        setClientSecret(cfg?.clientSecret ?? "")
        setHasTokens(Boolean(tokens))
        setLoaded(true)
      })
      .catch((error) => console.error("Failed to load Antigravity OAuth config:", error))
  }, [])

  if (!loaded) return null

  const save = async () => {
    setStatus(null)
    try {
      await invoke("set_antigravity_oauth_config", {
        config: { clientId: clientId.trim(), clientSecret: clientSecret.trim() },
      })
      setStatus({ kind: "ok", text: t("settings.antigravity.saved") })
    } catch (error) {
      setStatus({ kind: "err", text: String(error) })
    }
  }

  const signIn = async () => {
    setStatus(null)
    setBusy(true)
    try {
      await invoke("set_antigravity_oauth_config", {
        config: { clientId: clientId.trim(), clientSecret: clientSecret.trim() },
      })
      const res = await invoke<{ hasTokens: boolean }>("start_antigravity_oauth")
      setHasTokens(Boolean(res?.hasTokens))
      setStatus({ kind: "ok", text: t("settings.antigravity.signedIn") })
    } catch (error) {
      setStatus({ kind: "err", text: String(error) })
    } finally {
      setBusy(false)
    }
  }

  const signOut = async () => {
    setStatus(null)
    try {
      await invoke("clear_antigravity_oauth_tokens")
      setHasTokens(false)
      setStatus({ kind: "ok", text: t("settings.antigravity.signedOut") })
    } catch (error) {
      setStatus({ kind: "err", text: String(error) })
    }
  }

  return (
    <SettingsSection title={t("settings.antigravity.title")} description={t("settings.antigravity.desc")}>
      <div className="space-y-2 rounded-lg border border-border/60 bg-muted/20 p-2.5">
        <label className="block text-xs text-muted-foreground">
          <span className="mb-0.5 block">{t("settings.antigravity.clientId")}</span>
          <input
            value={clientId}
            spellCheck={false}
            placeholder="1071006060591-....apps.googleusercontent.com"
            onChange={(e) => {
              setStatus(null)
              setClientId(e.target.value)
            }}
            className="fluent-control w-full"
          />
        </label>
        <label className="block text-xs text-muted-foreground">
          <span className="mb-0.5 block">{t("settings.antigravity.clientSecret")}</span>
          <div className="flex gap-1.5">
            <input
              type={showSecret ? "text" : "password"}
              value={clientSecret}
              spellCheck={false}
              placeholder="GOCSPX-..."
              onChange={(e) => {
                setStatus(null)
                setClientSecret(e.target.value)
              }}
              className="fluent-control flex-1"
            />
            <button
              type="button"
              onClick={() => setShowSecret((v) => !v)}
              className="fluent-button px-2 text-xs"
            >
              {showSecret ? t("settings.antigravity.hide") : t("settings.antigravity.show")}
            </button>
          </div>
        </label>
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <button type="button" onClick={save} className="fluent-button text-xs">
            {t("settings.antigravity.save")}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={signIn}
            className="fluent-button text-xs font-medium"
          >
            {busy ? t("settings.antigravity.signingIn") : t("settings.antigravity.signIn")}
          </button>
          {hasTokens && (
            <button type="button" onClick={signOut} className="fluent-button text-xs text-muted-foreground">
              {t("settings.antigravity.signOut")}
            </button>
          )}
        </div>
        {status && (
          <p className={`text-xs ${status.kind === "err" ? "text-destructive" : "text-muted-foreground"}`}>
            {status.text}
          </p>
        )}
      </div>
    </SettingsSection>
  )
}
