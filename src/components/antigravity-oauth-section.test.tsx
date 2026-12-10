import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { invoke, isTauri } from "@tauri-apps/api/core"
import { AntigravityOAuthSection } from "@/components/antigravity-oauth-section"

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  isTauri: vi.fn(() => true),
}))

describe("AntigravityOAuthSection", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(isTauri).mockReturnValue(true)
    vi.mocked(invoke).mockImplementation(async (cmd) => {
      if (cmd === "get_antigravity_oauth_config") {
        return { clientId: "id-1", clientSecret: "sec-1" }
      }
      if (cmd === "has_antigravity_oauth_tokens") {
        return false
      }
      if (cmd === "start_antigravity_oauth") {
        return { hasTokens: true }
      }
      return undefined
    })
  })

  it("loads config, saves updated credentials, and starts PKCE OAuth sign-in", async () => {
    const user = userEvent.setup()
    render(<AntigravityOAuthSection />)

    const idInput = await screen.findByDisplayValue("id-1")
    await user.clear(idInput)
    await user.type(idInput, "id-2")

    await user.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() => {
      expect(invoke).toHaveBeenCalledWith("set_antigravity_oauth_config", {
        config: { clientId: "id-2", clientSecret: "sec-1" },
      })
    })

    await user.click(screen.getByRole("button", { name: "Sign in with Google" }))
    await waitFor(() => {
      expect(invoke).toHaveBeenCalledWith("start_antigravity_oauth")
    })
    expect(await screen.findByRole("button", { name: "Sign out" })).toBeInTheDocument()
  })
})
