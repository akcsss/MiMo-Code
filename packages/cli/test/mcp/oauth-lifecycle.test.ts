import { expect, spyOn } from "bun:test"
import { Effect, Fiber, Layer } from "effect"
import { MCP } from "../../src/mcp"
import { McpAuth } from "../../src/mcp/auth"
import { ManagedClient } from "../../src/mcp/managed-client"
import { McpOAuthCallback } from "../../src/mcp/oauth-callback"
import * as CrossSpawnSpawner from "../../src/effect/cross-spawn-spawner"
import { provideTmpdirInstance } from "../fixture/fixture"
import { testEffect } from "../lib/effect"

const it = testEffect(Layer.mergeAll(MCP.defaultLayer, McpAuth.defaultLayer, CrossSpawnSpawner.defaultLayer))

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
        const auth = yield* McpAuth.Service
        const active = (yield* mcp.clients()).example!
        expect(active.transport).toBeDefined()

        for (let i = 0; i < 2; i++) {
          const result = yield* mcp.startAuth("example")
          expect(result).toEqual({ authorizationUrl: "", oauthState: expect.any(String) })
          expect(clients).toHaveLength(i + 2)
          expect(clients.at(-1)!.transport).toBeUndefined()
          expect(yield* auth.getOAuthState("example")).toBeUndefined()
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

// [TP-R27-01] Real MCP transport rejects an expired grant. The UI asks the engine for this session only.
it.live("a rejected tool is never replayed and only its calling session gets the reconnect prompt", () =>
  Effect.gen(function* () {
    const { HostMcp } = yield* Effect.promise(() => import("../../src/mcp/host"))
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
    HostMcp.configureOAuth({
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
        await HostMcp.oauth?.close()
        HostMcp.oauth = undefined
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
    const { HostMcp } = yield* Effect.promise(() => import("../../src/mcp/host"))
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
    HostMcp.configureOAuth({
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
        await HostMcp.oauth?.close()
        HostMcp.oauth = undefined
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
        expect(HostMcp.oauth?.pending("sseOnly")).toBe("waiting")
        yield* Fiber.interrupt(fiber)
        expect(HostMcp.oauth?.pending("sseOnly")).toBeUndefined()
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
