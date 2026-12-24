import { expect, test } from "bun:test"
import { RemoteOAuth, registration, dynamicRegistration, type OAuthHost } from "../../src/mcp/remote-oauth"
import { McpOAuthCallback } from "../../src/mcp/oauth-callback"
import { createHash } from "node:crypto"

// [TP-R25-02]
test("registration selects only advertised strategies, explicit choices never fall back", () => {
  const options = { clientId: "own", cimd: "https://example.org/client.json", supportsCimd: true, dcr: true }
  expect(registration("auto", options)).toBe("own")
  expect(registration("auto", { ...options, clientId: undefined })).toBe(options.cimd)
  expect(registration("auto", { ...options, clientId: undefined, cimd: undefined })).toBe(dynamicRegistration)
  expect(registration("cimd", { ...options, supportsCimd: false })).toBeUndefined()
  expect(registration("dcr", { ...options, dcr: false })).toBeUndefined()
  expect(registration("auto", { supportsCimd: true, dcr: false })).toBeUndefined()
})

// [TP-R26-01] [TP-R26-02] [TP-R27-01]
test("loopback PKCE, rotation, concurrent refresh, revocation and stale callback", async () => {
  let challenge = ""
  let refresh = 0
  let calls = 0
  let stored: string | undefined
  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(req) {
      const u = new URL(req.url)
      if (u.pathname === "/.well-known/oauth-protected-resource/mcp")
        return Response.json({
          resource: u.origin + "/mcp",
          authorization_servers: [u.origin],
          scopes_supported: ["mcp"],
        })
      if (u.pathname === "/.well-known/oauth-authorization-server")
        return Response.json({
          issuer: u.origin,
          authorization_endpoint: u.origin + "/auth",
          token_endpoint: u.origin + "/token",
          client_id_metadata_document_supported: true,
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        })
      if (u.pathname === "/token") {
        const data = new URLSearchParams(await req.text())
        if (data.get("grant_type") === "refresh_token") {
          refresh++
          if (refresh > 1) return Response.json({ error: "invalid_grant" }, { status: 400 })
          expect(data.get("refresh_token")).toBe("first")
          return Response.json({
            access_token: "valid",
            token_type: "Bearer",
            expires_in: 3600,
            refresh_token: "second",
          })
        }
        expect(createHash("sha256").update(data.get("code_verifier")!).digest("base64url")).toBe(challenge)
        return Response.json({ access_token: "short", refresh_token: "first", expires_in: 1, token_type: "Bearer" })
      }
      calls++
      return new Response(null, {
        status: req.headers.get("authorization") === "Bearer valid" && calls < 3 ? 200 : 401,
      })
    },
  })
  const config = { type: "remote" as const, url: server.url.origin + "/mcp" }
  let callback = ""
  const host: OAuthHost = {
    clientMetadataUrl: "https://example.org/client.json",
    read: () => stored,
    write: async (value) => {
      stored = value
    },
    async open(link) {
      const params = new URL(link).searchParams
      expect(params.get("client_id")).toBe("https://example.org/client.json")
      expect(params.get("code_challenge_method")).toBe("S256")
      expect(params.get("scope")).toBe("mcp")
      challenge = params.get("code_challenge")!
      callback = params.get("redirect_uri") + "?code=test&state=" + params.get("state")
      await fetch(callback)
    },
  }
  try {
    const manager = new RemoteOAuth(host)
    await manager.login("example", config, "auto")
    expect(stored).toContain("first")
    const restarted = new RemoteOAuth(host)
    const resource = restarted.transport("example", config)
    expect((await Promise.all([resource(config.url), resource(config.url)])).map((r) => r.status)).toEqual([200, 200])
    expect(refresh).toBe(1)
    expect(stored).toContain("second")
    await expect(
      resource(config.url, { method: "POST", body: JSON.stringify({ method: "tools/call" }) }),
    ).rejects.toThrow()
    expect(calls).toBe(3)
    expect(restarted.expired("example", config)).toBe(true)
    expect(stored ?? "").not.toContain("second")
    expect(McpOAuthCallback.isRunning()).toBe(false)
    await restarted.login("example", config, "auto")
    const oldTransport = restarted.transport("example", config)
    await restarted.configurationChanged("example", config, { ...config, url: server.url.origin + "/other" })
    expect(restarted.authorized("example", config)).toBe(false)
    await restarted.login("example", config, "auto")
    await expect(oldTransport(config.url)).rejects.toThrow()
    expect(calls).toBe(3)
    await restarted.forget("example", config)
    host.open = async () => {
      restarted.cancel("example")
    }
    await expect(restarted.login("example", config, "auto")).rejects.toThrow()
    expect(restarted.authorized("example", config)).toBe(false)
  } finally {
    await McpOAuthCallback.stop()
    server.stop(true)
  }
})
