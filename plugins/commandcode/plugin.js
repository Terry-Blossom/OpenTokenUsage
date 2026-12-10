(function () {
  var AUTH_PATH = "~/.commandcode/auth.json"
  var API_ORIGIN = "https://api.commandcode.ai"
  var ALPHA_CREDITS_URL = API_ORIGIN + "/alpha/billing/credits"
  var INTERNAL_CREDITS_URL = API_ORIGIN + "/internal/billing/credits"
  var FIVE_HOUR_MS = 5 * 60 * 60 * 1000
  var WEEK_MS = 7 * 24 * 60 * 60 * 1000
  var MONTH_MS = 30 * 24 * 60 * 60 * 1000
  var NOT_SET_UP_ERROR = "No COMMAND_CODE_API_KEY found. Set up environment variable first."

  function trimString(value) {
    return typeof value === "string" ? value.trim() : ""
  }

  function readJson(ctx, path) {
    if (!ctx.host.fs || !ctx.host.fs.exists(path)) return null
    try {
      return ctx.util.tryParseJson(ctx.host.fs.readText(path))
    } catch {
      return null
    }
  }

  function extractFromAuthObj(obj) {
    if (!obj || typeof obj !== "object") return { apiKey: "", sessionCookie: "" }
    var apiKey =
      trimString(obj.apiKey) ||
      trimString(obj.api_key) ||
      trimString(obj.key) ||
      trimString(obj.token) ||
      trimString(obj.accessToken) ||
      trimString(obj.access_token)
    var sessionCookie =
      trimString(obj.sessionCookie) ||
      trimString(obj.session_cookie) ||
      trimString(obj.cookie)
    return { apiKey: apiKey, sessionCookie: sessionCookie }
  }

  function loadCredentials(ctx) {
    var apiKey = ""
    var sessionCookie = ""

    if (ctx.host.env && typeof ctx.host.env.get === "function") {
      try {
        apiKey = trimString(ctx.host.env.get("COMMAND_CODE_API_KEY"))
        sessionCookie = trimString(ctx.host.env.get("COMMAND_CODE_SESSION_COOKIE"))
      } catch {}
    }

    var homeAuth = readJson(ctx, AUTH_PATH)
    if (homeAuth) {
      var parsedHome = extractFromAuthObj(homeAuth)
      if (!apiKey) apiKey = parsedHome.apiKey
      if (!sessionCookie) sessionCookie = parsedHome.sessionCookie
    }

    if (ctx.app && ctx.app.pluginDataDir) {
      var localAuth = readJson(ctx, ctx.app.pluginDataDir + "/auth.json")
      if (localAuth) {
        var parsedLocal = extractFromAuthObj(localAuth)
        if (!apiKey) apiKey = parsedLocal.apiKey
        if (!sessionCookie) sessionCookie = parsedLocal.sessionCookie
      }
    }

    return { apiKey: apiKey, sessionCookie: sessionCookie }
  }

  function requestCredits(ctx, url, headers) {
    try {
      return ctx.util.request({
        method: "GET",
        url: url,
        headers: headers,
        timeoutMs: 15000,
      })
    } catch {
      throw "Request failed. Check your connection."
    }
  }

  function finiteNumber(value) {
    if (typeof value === "number") return Number.isFinite(value) ? value : null
    if (typeof value === "string" && value.trim()) {
      var n = Number(value.trim())
      return Number.isFinite(n) ? n : null
    }
    return null
  }

  function roundMoney(value) {
    return Math.round(value * 100) / 100
  }

  function toIsoOrNull(ctx, value) {
    if (typeof value !== "string" && typeof value !== "number") return null
    var ms = ctx.util.parseDateMs(value)
    return ms !== null ? ctx.util.toIso(ms) : null
  }

  function buildWindowLine(ctx, label, win, periodMs) {
    if (!win || typeof win !== "object") return null
    var cap = finiteNumber(win.cap !== undefined ? win.cap : win.limit)
    var used = finiteNumber(win.used)
    if (cap === null || cap <= 0 || used === null) return null
    return ctx.line.progress({
      label: label,
      used: roundMoney(Math.max(0, used)),
      limit: roundMoney(cap),
      format: { kind: "dollars" },
      resetsAt: toIsoOrNull(ctx, win.resetAt || win.resetsAt),
      periodDurationMs: periodMs,
    })
  }

  function buildMonthlyLine(ctx, credits) {
    if (!credits || typeof credits !== "object") return null
    var mc = credits.monthlyCredits
    if (mc && typeof mc === "object") {
      var cap = finiteNumber(mc.cap !== undefined ? mc.cap : mc.limit)
      var rem = finiteNumber(mc.remaining)
      var used = finiteNumber(mc.used)
      if (used === null && cap !== null && rem !== null) {
        used = Math.max(0, cap - rem)
      }
      if (cap !== null && cap > 0 && used !== null) {
        return ctx.line.progress({
          label: "Monthly",
          used: roundMoney(Math.max(0, used)),
          limit: roundMoney(cap),
          format: { kind: "dollars" },
          resetsAt: toIsoOrNull(ctx, mc.resetAt || mc.resetsAt || credits.resetAt),
          periodDurationMs: MONTH_MS,
        })
      }
    }
    var monthlyVal = finiteNumber(mc)
    var monthlyCap = finiteNumber(credits.monthlyCap !== undefined ? credits.monthlyCap : credits.monthlyCreditsCap)
    var monthlyUsed = finiteNumber(credits.monthlyUsed)
    if (monthlyCap !== null && monthlyCap > 0) {
      var u = monthlyUsed !== null ? monthlyUsed : (monthlyVal !== null ? Math.max(0, monthlyCap - monthlyVal) : null)
      if (u !== null) {
        return ctx.line.progress({
          label: "Monthly",
          used: roundMoney(Math.max(0, u)),
          limit: roundMoney(monthlyCap),
          format: { kind: "dollars" },
          resetsAt: toIsoOrNull(ctx, credits.resetAt || credits.resetsAt),
          periodDurationMs: MONTH_MS,
        })
      }
    }
    if (monthlyVal !== null) {
      return ctx.line.text({
        label: "Monthly",
        value: "$" + roundMoney(monthlyVal).toFixed(2),
      })
    }
    return null
  }

  function probe(ctx) {
    var creds = loadCredentials(ctx)
    if (!creds.apiKey && !creds.sessionCookie) {
      throw NOT_SET_UP_ERROR
    }

    var resp = null
    if (creds.apiKey) {
      resp = requestCredits(ctx, ALPHA_CREDITS_URL, {
        Authorization: "Bearer " + creds.apiKey,
        Accept: "application/json",
        "User-Agent": "OpenTokenUsage",
      })
      if ((ctx.util.isAuthStatus(resp.status) || resp.status === 404) && creds.sessionCookie) {
        resp = requestCredits(ctx, INTERNAL_CREDITS_URL, {
          Cookie: creds.sessionCookie,
          Accept: "application/json",
          "User-Agent": "OpenTokenUsage",
        })
      } else if (resp.status === 404 && !creds.sessionCookie) {
        resp = requestCredits(ctx, INTERNAL_CREDITS_URL, {
          Authorization: "Bearer " + creds.apiKey,
          Accept: "application/json",
          "User-Agent": "OpenTokenUsage",
        })
      }
    } else {
      resp = requestCredits(ctx, INTERNAL_CREDITS_URL, {
        Cookie: creds.sessionCookie,
        Accept: "application/json",
        "User-Agent": "OpenTokenUsage",
      })
    }

    if (ctx.util.isAuthStatus(resp.status)) {
      throw "Command Code authentication failed or expired."
    }
    if (resp.status === 429) {
      throw "Command Code rate limited (HTTP 429). Try again later."
    }
    if (resp.status < 200 || resp.status >= 300) {
      throw "Request failed (HTTP " + String(resp.status) + "). Try again later."
    }

    var data = ctx.util.tryParseJson(resp.bodyText)
    if (!data || typeof data !== "object") {
      throw "Could not parse usage data."
    }

    var lines = []
    var wl = data.windowLimits || {}
    var fiveHour = buildWindowLine(ctx, "Session", wl.fiveHour, FIVE_HOUR_MS)
    if (fiveHour) lines.push(fiveHour)

    var weekly = buildWindowLine(ctx, "Weekly", wl.weekly, WEEK_MS)
    if (weekly) lines.push(weekly)

    var monthly = buildMonthlyLine(ctx, data.credits)
    if (monthly) lines.push(monthly)

    if (lines.length === 0) {
      throw "Could not parse usage data."
    }

    var plan = trimString(data.plan || data.tier || (data.credits && data.credits.plan)) || "GOAT"
    return { plan: plan, lines: lines }
  }

  function accountKey(ctx) {
    var auth = readJson(ctx, AUTH_PATH)
    if (!auth || typeof auth !== "object") return null
    var id = trimString(auth.userId || auth.user_id || auth.email || auth.accountId)
    return id || null
  }

  globalThis.__openusage_plugin = { id: "commandcode", probe: probe, accountKey: accountKey }
})()
