import { beforeEach, describe, expect, it, vi } from "vitest"
import { makeCtx } from "../test-helpers.js"

const loadPlugin = async () => {
  await import("./plugin.js")
  return globalThis.__openusage_plugin
}

describe("commandcode plugin", () => {
  beforeEach(() => {
    vi.resetModules()
    delete globalThis.__openusage_plugin
  })

  it("throws not-set-up error when no credentials exist", async () => {
    const ctx = makeCtx()
    const plugin = await loadPlugin()
    expect(() => plugin.probe(ctx)).toThrow("No COMMAND_CODE_API_KEY found. Set up environment variable first.")
    expect(ctx.host.http.request).not.toHaveBeenCalled()
  })

  it("reads ~/.commandcode/auth.json and parses 5h, weekly, and monthly metrics", async () => {
    const ctx = makeCtx()
    ctx.host.fs.writeText(
      "~/.commandcode/auth.json",
      JSON.stringify({ apiKey: "cc_live_123", userId: "usr_1" })
    )
    ctx.host.http.request.mockImplementation((opts) => {
      expect(opts.url).toBe("https://api.commandcode.ai/alpha/billing/credits")
      expect(opts.headers.Authorization).toBe("Bearer cc_live_123")
      return {
        status: 200,
        bodyText: JSON.stringify({
          plan: "GOAT",
          windowLimits: {
            fiveHour: { used: 3.5, cap: 15, exceeded: false, resetAt: "2026-12-10T10:00:00Z" },
            weekly: { used: 18.25, cap: 50, exceeded: false, resetAt: "2026-12-14T00:00:00Z" },
          },
          credits: {
            monthlyCredits: { used: 42, cap: 100, resetAt: "2027-01-01T00:00:00Z" },
          },
        }),
      }
    })

    const plugin = await loadPlugin()
    expect(plugin.accountKey(ctx)).toBe("usr_1")

    const res = plugin.probe(ctx)
    expect(res.plan).toBe("GOAT")
    expect(res.lines).toHaveLength(3)
    expect(res.lines[0]).toMatchObject({ label: "Session", used: 3.5, limit: 15, format: { kind: "dollars" } })
    expect(res.lines[1]).toMatchObject({ label: "Weekly", used: 18.25, limit: 50, format: { kind: "dollars" } })
    expect(res.lines[2]).toMatchObject({ label: "Monthly", used: 42, limit: 100, format: { kind: "dollars" } })
  })

  it("falls back to /internal/billing/credits with session cookie on 401", async () => {
    const ctx = makeCtx()
    ctx.host.env.get.mockImplementation((name) => {
      if (name === "COMMAND_CODE_API_KEY") return "cc_bad"
      if (name === "COMMAND_CODE_SESSION_COOKIE") return "cc_sess=xyz"
      return null
    })
    ctx.host.http.request.mockImplementation((opts) => {
      if (opts.url.endsWith("/alpha/billing/credits")) {
        return { status: 401, bodyText: "" }
      }
      expect(opts.url).toBe("https://api.commandcode.ai/internal/billing/credits")
      expect(opts.headers.Cookie).toBe("cc_sess=xyz")
      return {
        status: 200,
        bodyText: JSON.stringify({
          windowLimits: {
            fiveHour: { used: 1, cap: 10, resetAt: "2026-12-10T10:00:00Z" },
          },
          credits: { monthlyCredits: 80 },
        }),
      }
    })

    const plugin = await loadPlugin()
    const res = plugin.probe(ctx)
    expect(res.lines[0].label).toBe("Session")
    expect(res.lines[1]).toMatchObject({ label: "Monthly", value: "$80.00" })
  })

  it("handles 401/403 and 429 responses cleanly", async () => {
    const ctx = makeCtx()
    ctx.host.env.get.mockImplementation((name) => (name === "COMMAND_CODE_API_KEY" ? "cc_key" : null))

    ctx.host.http.request.mockReturnValue({ status: 403, bodyText: "" })
    const plugin = await loadPlugin()
    expect(() => plugin.probe(ctx)).toThrow("authentication failed or expired")

    ctx.host.http.request.mockReturnValue({ status: 429, bodyText: "" })
    expect(() => plugin.probe(ctx)).toThrow("rate limited (HTTP 429)")
  })
})
