import { expect, spyOn } from "bun:test"
import { Effect, Fiber, Layer } from "effect"
import { MCP } from "../../src/mcp"
import { EffectBridge } from "../../src/effect"
import { McpOAuth } from "../../src/mcp/remote-oauth"
import { ManagedClient } from "../../src/mcp/managed-client"
import { McpOAuthCallback } from "../../src/mcp/oauth-callback"
import * as CrossSpawnSpawner from "../../src/effect/cross-spawn-spawner"
import { provideTmpdirInstance } from "../fixture/fixture"
import { testEffect } from "../lib/effect"

const it = testEffect(Layer.mergeAll(MCP.defaultLayer, CrossSpawnSpawner.defaultLayer))

it.live("startAuth closes no-redirect probes without replacing the active MCP connection", () =>
  Effect.gen(function* () {
    const clients: ManagedClient[] = []
    const original = ManagedClient.prototype.connect
    // Observe ownership while keeping the real SDK and HTTP transport in use.
    const connect = spyOn(ManagedClient.prototype, "connect").mockImplementation(function (
      this: ManagedClient,
      ...args
    ) {
      clients.push(this)
      return original.apply(this, args)
    })
    yield* Effect.addFinalizer(() =>
      Effect.promise(async () => {
        connect.mockRestore()
        await Promise.all(clients.map((client) => client.close()))
        await McpOAuthCallback.stop()
      }),
    )
    const server = yield* Effect.acquireRelease(
      Effect.sync(() =>
        Bun.serve({
          hostname: "127.0.0.1",
          port: 0,
          async fetch(request) {
            if (request.method !== "POST") return new Response(null, { status: 405 })
            const message = await request.json()
            if (message.id == null) return new Response(null, { status: 202 })
            const result =
              message.method === "initialize"
                ? {
                    protocolVersion: "2024-11-05",
                    capabilities: { tools: {} },
                    serverInfo: { name: "test-server", version: "1" },
                  }
                : { tools: [] }
            return Response.json({ jsonrpc: "2.0", id: message.id, result })
          },
        }),
      ),
      (server) => Effect.promise(() => server.stop(true)),
    )

    yield* provideTmpdirInstance((dir) =>
      Effect.gen(function* () {
        yield* Effect.promise(() =>
          Bun.write(
            `${dir}/mimocode.json`,
            JSON.stringify({ mcp: { example: { type: "remote", url: `${server.url}mcp` } } }),
          ),
        )
        const mcp = yield* MCP.Service
        const active = (yield* mcp.clients()).example!
        expect(active.transport).toBeDefined()

        for (let i = 0; i < 2; i++) {
          const result = yield* mcp.startAuth("example")
          expect(result).toEqual({ authorizationUrl: "", oauthState: expect.any(String) })
          expect(clients).toHaveLength(i + 2)
          expect(clients.at(-1)!.transport).toBeUndefined()
          expect((yield* mcp.clients()).example).toBe(active)
          expect(active.transport).toBeDefined()
        }

        yield* mcp.disconnect("example")
        expect(active.transport).toBeUndefined()
      }),
    )
    expect(clients.every((client) => client.transport == null)).toBe(true)
  }),
)

// Real MCP transport rejects an expired grant. The UI asks the engine for this session only.
it.live("a rejected tool is never replayed and only its calling session gets the reconnect prompt", () =>
  Effect.gen(function* () {
    let stored: string | undefined
    let calls = 0
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const { origin, pathname } = new URL(request.url)
        if (pathname === "/.well-known/oauth-protected-resource/mcp")
          return Response.json({ resource: origin + "/mcp", authorization_servers: [origin] })
        if (pathname === "/.well-known/oauth-authorization-server")
          return Response.json({
            issuer: origin,
            authorization_endpoint: origin + "/auth",
            token_endpoint: origin + "/token",
            response_types_supported: ["code"],
            code_challenge_methods_supported: ["S256"],
          })
        if (pathname === "/token") return Response.json({ access_token: "test-access", token_type: "Bearer" })
        if (request.method !== "POST") return new Response(null, { status: 405 })
        const msg = (await request.json()) as { id?: number; method: string }
        if (msg.method === "tools/call") calls++
        if (!request.headers.has("authorization") || msg.method === "tools/call")
          return new Response(null, { status: 401 })
        if (msg.id == null) return new Response(null, { status: 202 })
        const result =
          msg.method === "initialize"
            ? {
                protocolVersion: "2025-03-26",
                capabilities: { tools: {} },
                serverInfo: { name: "example", version: "1" },
              }
            : { tools: [{ name: "save", inputSchema: { type: "object" } }] }
        return Response.json({ jsonrpc: "2.0", id: msg.id, result })
      },
    })
    McpOAuth.configure({
      read: () => stored,
      write: async (value) => {
        stored = value
      },
      async open(url) {
        const query = new URL(url).searchParams
        await fetch(query.get("redirect_uri") + "?code=ok&state=" + query.get("state"))
      },
    })
    yield* Effect.addFinalizer(() =>
      Effect.promise(async () => {
        await McpOAuth.reset()
        await server.stop(true)
      }),
    )
    yield* provideTmpdirInstance(() =>
      Effect.gen(function* () {
        const mcp = yield* MCP.Service
        yield* mcp.add("library", { type: "remote", url: server.url.origin + "/mcp", oauth: { clientId: "example" } })
        expect((yield* mcp.status()).library?.status).toBe("needs_auth")
        expect(yield* mcp.authenticate("library")).toEqual({ status: "connected", oauth: true })
        expect(yield* mcp.oauthTools!("library")).toMatchObject([{ name: "save" }])
        const context = { sessionId: "ses_example", turnId: "turn_example", actorId: "main" }
        const tools = yield* mcp.tools(context)
        const execute = tools.library_save!.execute!
        yield* Effect.promise(async () => {
          await expect(Promise.resolve(execute({}, { toolCallId: "call_example", messages: [] }))).rejects.toThrow()
        })
        expect(calls).toBe(1)
        expect(yield* mcp.oauthIncident!("ses_other")).toBeUndefined()
        expect(yield* mcp.oauthIncident!(context.sessionId)).toBe("library")
        expect((yield* mcp.status()).library).toMatchObject({ status: "needs_auth", expired: true })
        expect((yield* mcp.readiness!()).servers.find((item) => item.name === "library")).toEqual({
          name: "library",
          status: "needs_auth",
        })
        yield* mcp.oauthIncident!(context.sessionId, "library")
        expect(yield* mcp.oauthIncident!(context.sessionId)).toBeUndefined()
        yield* MCP.releaseTurnClients(context)

        // Reconnect, trigger expiry on a new session, and verify removeAuth clears the incident.
        expect(yield* mcp.authenticate("library")).toEqual({ status: "connected", oauth: true })
        const second = { sessionId: "ses_remove", turnId: "turn_remove", actorId: "main" }
        const secondTools = yield* mcp.tools(second)
        yield* Effect.promise(async () => {
          await expect(
            Promise.resolve(secondTools.library_save.execute!({}, { toolCallId: "call_remove", messages: [] })),
          ).rejects.toThrow()
        })
        expect(yield* mcp.oauthIncident!(second.sessionId)).toBe("library")
        yield* mcp.removeAuth("library")
        expect(yield* mcp.oauthIncident!(second.sessionId)).toBeUndefined()
        yield* MCP.releaseTurnClients(second)
      }),
    )
  }),
)

it.live("interrupting authenticate releases the OAuth login slot and SSE 401 resolves to needs_auth", () =>
  Effect.gen(function* () {
    let stored: string | undefined
    let opened = Promise.withResolvers<void>()
    let autoComplete = false
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const { origin, pathname } = new URL(request.url)
        if (pathname === "/.well-known/oauth-protected-resource/sse")
          return Response.json({ resource: origin + "/sse", authorization_servers: [origin] })
        if (pathname === "/.well-known/oauth-authorization-server")
          return Response.json({
            issuer: origin,
            authorization_endpoint: origin + "/auth",
            token_endpoint: origin + "/token",
            response_types_supported: ["code"],
            code_challenge_methods_supported: ["S256"],
          })
        if (pathname === "/token") return Response.json({ access_token: "sse-access", token_type: "Bearer" })
        // StreamableHTTP POST gets 405 so connectRemote falls back to SSE GET, which returns 401.
        if (request.method === "POST") return new Response(null, { status: 405 })
        return new Response(null, { status: 401 })
      },
    })
    McpOAuth.configure({
      read: () => stored,
      write: async (value) => {
        stored = value
      },
      async open(url) {
        opened.resolve()
        if (!autoComplete) return
        const query = new URL(url).searchParams
        await fetch(query.get("redirect_uri") + "?code=ok&state=" + query.get("state"))
      },
    })
    yield* Effect.addFinalizer(() =>
      Effect.promise(async () => {
        await McpOAuth.reset()
        await server.stop(true)
      }),
    )
    yield* provideTmpdirInstance(() =>
      Effect.gen(function* () {
        const mcp = yield* MCP.Service
        yield* mcp.add("sseOnly", { type: "remote", url: server.url.origin + "/sse", oauth: { clientId: "example" } })
        expect((yield* mcp.status()).sseOnly?.status).toBe("needs_auth")
        const fiber = yield* Effect.forkChild(mcp.authenticate("sseOnly"))
        yield* Effect.promise(() => opened.promise)
        expect(McpOAuth.current().pending("sseOnly")).toBe("waiting")
        yield* Fiber.interrupt(fiber)
        expect(McpOAuth.current().pending("sseOnly")).toBeUndefined()
        expect(McpOAuthCallback.isRunning()).toBe(false)
        opened = Promise.withResolvers<void>()
        autoComplete = true
        // Slot is free for a follow-up login attempt (fails on reconnect since /sse still returns 401, not slot conflict).
        const next = yield* mcp.authenticate("sseOnly")
        expect(next.status).toBe("needs_auth")
      }),
    )
  }),
)

it.live("401 during tools/list resolves to needs_auth, stale clients are pruned/closed, add() retires replaced grants, and incident dismiss works without name", () =>
  Effect.gen(function* () {
    let stored: string | undefined
    let requireAuthOnToolsList = true
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const { origin, pathname } = new URL(request.url)
        if (pathname === "/.well-known/oauth-protected-resource/mcp") {
          return Response.json({ resource: `${origin}/mcp`, authorization_servers: [origin] })
        }
        if (pathname === "/.well-known/oauth-authorization-server") {
          return Response.json({
            issuer: origin,
            authorization_endpoint: `${origin}/auth`,
            token_endpoint: `${origin}/token`,
            response_types_supported: ["code"],
            code_challenge_methods_supported: ["S256"],
          })
        }
        if (pathname === "/token") {
          return Response.json({ access_token: "tools-token", token_type: "Bearer", expires_in: 3600 })
        }
        if (request.method !== "POST") return new Response(null, { status: 405 })
        const msg = (await request.json()) as { id?: number; method: string }
        if (msg.id == null) return new Response(null, { status: 202 })
        if (msg.method === "initialize") {
          return Response.json({
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              protocolVersion: "2025-03-26",
              capabilities: { tools: {} },
              serverInfo: { name: "tools-auth", version: "1" },
            },
          })
        }
        if (requireAuthOnToolsList && request.headers.get("authorization") !== "Bearer tools-token") {
          return new Response(null, { status: 401 })
        }
        if (msg.method === "tools/call") {
          return new Response(null, { status: 401 })
        }
        return Response.json({
          jsonrpc: "2.0",
          id: msg.id,
          result: { tools: [{ name: "query", inputSchema: { type: "object" } }] },
        })
      },
    })

    McpOAuth.configure({
      read: () => stored,
      write: async (value) => {
        stored = value
      },
      async open(url) {
        const query = new URL(url).searchParams
        await fetch(`${query.get("redirect_uri")}?code=ok&state=${query.get("state")}`)
      },
    })
    yield* Effect.addFinalizer(() =>
      Effect.promise(async () => {
        await McpOAuth.reset()
        await server.stop(true)
      }),
    )

    yield* provideTmpdirInstance(() =>
      Effect.gen(function* () {
        const mcp = yield* MCP.Service
        const cfg = { type: "remote" as const, url: `${server.url.origin}/mcp`, oauth: { clientId: "client-a" } }
        // initialize returns 200, tools/list returns 401 -> must resolve to needs_auth, not failed.
        yield* mcp.add("gated", cfg)
        expect((yield* mcp.status()).gated?.status).toBe("needs_auth")

        // Authenticate and verify serverTools + clients().
        expect(yield* mcp.authenticate("gated")).toEqual({ status: "connected", oauth: true })
        expect(yield* mcp.serverTools!("gated")).toEqual([{ name: "query", description: undefined }])
        const liveClient = (yield* mcp.clients()).gated
        expect(liveClient).toBeDefined()

        // Trigger expiry via tools/call 401 -> stale client is pruned/closed on clients(), and dismiss(true) clears incident.
        const ctx = { sessionId: "ses_dismiss_all", turnId: "t1", actorId: "main" }
        const toolMap = yield* mcp.tools(ctx)
        yield* Effect.promise(async () => {
          await expect(Promise.resolve(toolMap.gated_query.execute!({}, { toolCallId: "c1", messages: [] }))).rejects.toThrow()
        })
        expect(yield* mcp.oauthIncident!(ctx.sessionId)).toBe("gated")
        yield* mcp.oauthIncident!(ctx.sessionId, true)
        expect(yield* mcp.oauthIncident!(ctx.sessionId)).toBeUndefined()
        yield* MCP.releaseTurnClients(ctx)
        expect((yield* mcp.clients()).gated).toBeUndefined()
        expect(liveClient?.transport).toBeUndefined()

        // Re-authenticate, then overwrite via add() with a new clientId -> old grant is retired automatically.
        expect(yield* mcp.authenticate("gated")).toEqual({ status: "connected", oauth: true })
        expect(McpOAuth.current().authorized("gated", cfg)).toBe(true)
        yield* mcp.add("gated", { ...cfg, oauth: { clientId: "client-b" } })
        expect(McpOAuth.current().authorized("gated", cfg)).toBe(false)

        // removeAuth on a disabled server keeps status disabled rather than flipping to needs_auth.
        requireAuthOnToolsList = false
        yield* mcp.add("disabled-oauth", { ...cfg, enabled: false })
        yield* mcp.removeAuth("disabled-oauth")
        expect((yield* mcp.status())["disabled-oauth"]).toEqual({ status: "disabled" })
      }),
    )
  }),
)

it.live("startAuth falls back to SSE and completes via loopback callback, host-disabled supportsOAuth is false, refreshHost retires old grants, removeAuth clears prior-config grants, and superseded finishAuth does not persist", () =>
  Effect.gen(function* () {
    const { HostMcp } = yield* Effect.promise(() => import("../../src/mcp/host"))
    let stored: string | undefined
    let tokenGate: PromiseWithResolvers<void> | undefined
    let tokenEntered: PromiseWithResolvers<void> | undefined
    let failToken = false
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const { origin, pathname } = new URL(request.url)
        if (pathname.startsWith("/.well-known/oauth-protected-resource/")) {
          const resourcePath = pathname.replace("/.well-known/oauth-protected-resource", "")
          return Response.json({ resource: `${origin}${resourcePath}`, authorization_servers: [origin] })
        }
        if (pathname === "/.well-known/oauth-authorization-server") {
          return Response.json({
            issuer: origin,
            authorization_endpoint: `${origin}/auth`,
            token_endpoint: `${origin}/token`,
            response_types_supported: ["code"],
            code_challenge_methods_supported: ["S256"],
          })
        }
        if (pathname === "/token") {
          tokenEntered?.resolve()
          if (tokenGate) await tokenGate.promise
          if (failToken) return Response.json({ error: "invalid_grant" }, { status: 400 })
          return Response.json({ access_token: "sse-token", token_type: "Bearer", expires_in: 3600 })
        }
        if (pathname === "/sse") {
          if (request.method === "POST") return new Response(null, { status: 405 })
          if (request.headers.get("authorization") !== "Bearer sse-token") {
            return new Response(null, { status: 401 })
          }
          // Authenticated SSE endpoint returns 401 on subsequent connect if needed; here respond 200 SSE stream.
          const stream = new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode("event: endpoint\ndata: /sse-msg\n\n"))
            },
          })
          return new Response(stream, { headers: { "content-type": "text/event-stream" } })
        }
        if (pathname === "/mcp") {
          if (request.headers.get("authorization") !== "Bearer sse-token") {
            return new Response(null, { status: 401 })
          }
          if (request.method !== "POST") return new Response(null, { status: 405 })
          const msg = (await request.json()) as { id?: number; method: string }
          if (msg.id == null) return new Response(null, { status: 202 })
          const result =
            msg.method === "initialize"
              ? {
                  protocolVersion: "2025-03-26",
                  capabilities: { tools: {} },
                  serverInfo: { name: "mcp", version: "1" },
                }
              : { tools: [{ name: "act", inputSchema: { type: "object" } }] }
          return Response.json({ jsonrpc: "2.0", id: msg.id, result })
        }
        return new Response(null, { status: 404 })
      },
    })

    McpOAuth.configure({
      read: () => stored,
      write: async (value) => {
        stored = value
      },
      async open(url) {
        const query = new URL(url).searchParams
        await fetch(`${query.get("redirect_uri")}?code=ok&state=${query.get("state")}`)
      },
    })
    yield* Effect.addFinalizer(() =>
      Effect.promise(async () => {
        tokenGate?.resolve()
        HostMcp.set({})
        await McpOAuth.reset()
        await server.stop(true)
      }),
    )

    yield* provideTmpdirInstance(() =>
      Effect.gen(function* () {
        const mcp = yield* MCP.Service

        // 1. Host-owned disabled remote server reports supportsOAuth === false (avoids HTTP 500).
        HostMcp.set({
          hostDisabled: { type: "remote", url: `${server.url.origin}/mcp`, enabled: false },
        })
        expect(yield* mcp.supportsOAuth("hostDisabled")).toBe(false)

        // 2. Host-owned remote server changed via HostMcp.set() retires old grant in refreshHost().
        const hostCfgA = { type: "remote" as const, url: `${server.url.origin}/mcp`, oauth: { clientId: "host-a" } }
        HostMcp.set({ hostAuth: hostCfgA })
        expect(yield* mcp.authenticate("hostAuth")).toEqual({ status: "connected", oauth: true })
        expect(McpOAuth.current().authorized("hostAuth", hostCfgA)).toBe(true)
        HostMcp.set({ hostAuth: { ...hostCfgA, oauth: { clientId: "host-b" } } })
        yield* mcp.status()
        expect(McpOAuth.current().authorized("hostAuth", hostCfgA)).toBe(false)
        HostMcp.set({})

        // 3. startAuth() falls back to SSE (POST 405 -> GET 401), binds callback with active state,
        //    and hitting the loopback callback URL completes auth instead of returning 400.
        const sseCfg = { type: "remote" as const, url: `${server.url.origin}/sse`, oauth: { clientId: "sse-id" } }
        yield* mcp.add("sseStart", sseCfg)
        const started = yield* mcp.startAuth("sseStart")
        expect(started.authorizationUrl).toContain(`${server.url.origin}/auth`)
        const params = new URL(started.authorizationUrl).searchParams
        const cbRes = yield* Effect.promise(() =>
          fetch(`${params.get("redirect_uri")}?code=cb-ok&state=${params.get("state")}`),
        )
        expect(cbRes.status).toBe(200)
        // Wait briefly for the passive callback handler to finish exchanging & releasing the callback server.
        yield* Effect.promise(async () => {
          for (let i = 0; i < 50 && !McpOAuth.current().authorized("sseStart", sseCfg); i++) {
            await Bun.sleep(20)
          }
        })
        expect(McpOAuth.current().authorized("sseStart", sseCfg)).toBe(true)
        expect(McpOAuthCallback.isRunning()).toBe(false)

        // 4. Superseded finishAuth() must NOT write the obsolete grant to storage, and failed finishAuth() releases callback.
        const mcpCfg = { type: "remote" as const, url: `${server.url.origin}/mcp`, oauth: { clientId: "m1" } }
        yield* mcp.add("raceSrv", mcpCfg)
        yield* mcp.startAuth("raceSrv")
        tokenEntered = Promise.withResolvers<void>()
        tokenGate = Promise.withResolvers<void>()
        const finishing = yield* Effect.forkChild(mcp.finishAuth("raceSrv", "stale-code"))
        yield* Effect.promise(() => tokenEntered!.promise)
        // Supersede by calling removeAuth before token exchange finishes.
        yield* mcp.removeAuth("raceSrv")
        tokenGate.resolve()
        tokenGate = undefined
        tokenEntered = undefined
        const finishRes = yield* Fiber.join(finishing)
        expect(finishRes).toEqual({ status: "failed", error: "OAuth attempt superseded" })
        expect(McpOAuth.current().authorized("raceSrv", mcpCfg)).toBe(false)
        expect(McpOAuthCallback.isRunning()).toBe(false)

        // Failed finishAuth() cleans up pending attempt & releases callback port.
        yield* mcp.startAuth("raceSrv")
        failToken = true
        const failedFinish = yield* mcp.finishAuth("raceSrv", "bad-code")
        failToken = false
        expect(failedFinish).toEqual({ status: "failed", error: "OAuth completion failed" })
        expect(McpOAuthCallback.isRunning()).toBe(false)

        // 5. removeAuth() clears grants saved under a prior config key even after config URL/clientId changed.
        const oldCfg = { type: "remote" as const, url: `${server.url.origin}/mcp`, oauth: { clientId: "old-id" } }
        yield* mcp.add("editedSrv", oldCfg)
        expect(yield* mcp.authenticate("editedSrv")).toEqual({ status: "connected", oauth: true })
        expect(McpOAuth.current().authorized("editedSrv", oldCfg)).toBe(true)
        // Simulate external grant leftover under oldCfg while config now has new-id:
        const rawBefore = stored
        yield* mcp.add("editedSrv", { ...oldCfg, oauth: { clientId: "new-id" } })
        stored = rawBefore
        expect(McpOAuth.current().authorized("editedSrv", oldCfg)).toBe(true)
        yield* mcp.removeAuth("editedSrv")
        expect(McpOAuth.current().authorized("editedSrv", oldCfg)).toBe(false)
      }),
    )
  }),
)

it.live("onToolFailure still records session incident even if pruneStaleClients() removes s.clients[name] mid-failure", () =>
  Effect.gen(function* () {
    let stored: string | undefined
    let onClearGrant: (() => Promise<void>) | undefined
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const { origin, pathname } = new URL(request.url)
        if (pathname === "/.well-known/oauth-protected-resource/mcp") {
          return Response.json({ resource: `${origin}/mcp`, authorization_servers: [origin] })
        }
        if (pathname === "/.well-known/oauth-authorization-server") {
          return Response.json({
            issuer: origin,
            authorization_endpoint: `${origin}/auth`,
            token_endpoint: `${origin}/token`,
            response_types_supported: ["code"],
            code_challenge_methods_supported: ["S256"],
          })
        }
        if (pathname === "/token") {
          return Response.json({ access_token: "race-tok", token_type: "Bearer", expires_in: 3600 })
        }
        if (request.method !== "POST") return new Response(null, { status: 405 })
        const msg = (await request.json()) as { id?: number; method: string }
        if (msg.id == null) return new Response(null, { status: 202 })
        if (msg.method === "tools/call" || request.headers.get("authorization") !== "Bearer race-tok") {
          return new Response(null, { status: 401 })
        }
        const result =
          msg.method === "initialize"
            ? {
                protocolVersion: "2025-03-26",
                capabilities: { tools: {} },
                serverInfo: { name: "race-incident", version: "1" },
              }
            : { tools: [{ name: "ping", inputSchema: { type: "object" } }] }
        return Response.json({ jsonrpc: "2.0", id: msg.id, result })
      },
    })

    McpOAuth.configure({
      read: () => stored,
      write: async (value) => {
        stored = value
        if (value === undefined && onClearGrant) {
          const hook = onClearGrant
          onClearGrant = undefined
          await hook()
        }
      },
      async open(url) {
        const query = new URL(url).searchParams
        await fetch(`${query.get("redirect_uri")}?code=ok&state=${query.get("state")}`)
      },
    })
    yield* Effect.addFinalizer(() =>
      Effect.promise(async () => {
        await McpOAuth.reset()
        await server.stop(true)
      }),
    )

    yield* provideTmpdirInstance(() =>
      Effect.gen(function* () {
        const mcp = yield* MCP.Service
        const bridge = yield* EffectBridge.make()
        const cfg = { type: "remote" as const, url: `${server.url.origin}/mcp`, oauth: { clientId: "race-c" } }
        yield* mcp.add("raced", cfg)
        expect(yield* mcp.authenticate("raced")).toEqual({ status: "connected", oauth: true })

        const ctx = { sessionId: "ses_pruned_race", turnId: "t_race", actorId: "main" }
        const tools = yield* mcp.tools(ctx)
        // Simulate concurrent GET /mcp polling pruning the expired client right as grant is cleared,
        // before tools/call unwinds into onToolFailure.
        onClearGrant = async () => {
          await bridge.promise(mcp.status())
        }
        yield* Effect.promise(async () => {
          await expect(
            Promise.resolve(tools.raced_ping.execute!({}, { toolCallId: "call_race", messages: [] })),
          ).rejects.toThrow()
        })
        expect((yield* mcp.clients()).raced).toBeUndefined()
        expect(yield* mcp.oauthIncident!(ctx.sessionId)).toBe("raced")
        yield* MCP.releaseTurnClients(ctx)
      }),
    )
  }),
)
