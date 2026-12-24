import { createHash, randomBytes } from "node:crypto"
import * as sdk from "@modelcontextprotocol/sdk/client/auth.js"
import type { OAuthClientInformationMixed, OAuthTokens } from "@modelcontextprotocol/sdk/shared/auth.js"
import type { ConfigMCP } from "../config/mcp"
import { McpOAuthCallback } from "./oauth-callback"
import { OAUTH_CALLBACK_PORT, OAUTH_CALLBACK_PATH } from "./oauth-provider"

export interface OAuthHost {
  clientMetadataUrl?: string
  open(url: string): Promise<unknown>
  read(): string | undefined
  write(value: string | undefined): Promise<void>
}
export function enabled(config: ConfigMCP.Info): config is Remote {
  return config.type === "remote" && config.oauth !== false && !new Headers(config.headers).has("authorization")
}

export type Registration = "auto" | "cimd" | "dcr"
type Remote = ConfigMCP.Remote
type Choice = { clientId?: string; cimd?: string; supportsCimd: boolean; dcr: boolean }
type Grant = {
  generation: string
  client: OAuthClientInformationMixed
  tokens: OAuthTokens
  expires?: number
  issuer: string
  endpoint: string
  resource?: string
  metadataUrl?: string
}
type Attempt = { signal: AbortController; url?: string }
const callback = "http://127.0.0.1:" + OAUTH_CALLBACK_PORT + OAUTH_CALLBACK_PATH

export class LoginRequired extends Error {
  constructor(readonly missing = false) {
    super(missing ? "OAuth client registration required" : "OAuth authentication required")
  }
}
export const dynamicRegistration = Symbol("DCR")
export function registration(mode: Registration, options: Choice) {
  if (mode === "auto" && options.clientId) return options.clientId
  if (mode !== "dcr" && options.supportsCimd && options.cimd) return options.cimd
  if (mode !== "cimd" && options.dcr) return dynamicRegistration
}

function safe(url: URL, loopback = false) {
  if (
    url.username ||
    url.password ||
    (url.protocol !== "https:" &&
      !(loopback && url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)))
  ) {
    throw new Error("Unsafe OAuth endpoint")
  }
  return url
}

function key(name: string, config: Remote) {
  const o = config.oauth || {}
  return createHash("sha256")
    .update(JSON.stringify([name, config.url, o.clientId, o.scope, o.redirectUri, o.clientSecret]))
    .digest("hex")
}

function withTokens(grant: Grant, tokens: OAuthTokens): Grant {
  if (!tokens.access_token || tokens.token_type.toLowerCase() !== "bearer" || (tokens.expires_in ?? 1) <= 0)
    throw new Error("Invalid OAuth token response")
  return { ...grant, tokens, expires: tokens.expires_in ? Date.now() + tokens.expires_in * 1000 : undefined }
}

// A single host owns all workspace connections. Never cache bearer headers on a transport.
export class RemoteOAuth {
  private stopped = false
  private attempts = new Map<string, Attempt>()
  private refreshes = new Map<string, Promise<Grant>>()
  private invalid = new Set<string>()
  private challenges = new Map<string, ReturnType<typeof sdk.extractWWWAuthenticateParams>>()
  private mutations: Promise<void> = Promise.resolve()

  constructor(private host: OAuthHost) {}

  private all(): Record<string, Grant> {
    return JSON.parse(this.host.read() ?? "{}")
  }
  async configurationChanged(name: string, previous: Remote, next?: Remote) {
    if (previous.type !== "remote" || !enabled(previous)) return
    if (!next || !enabled(next) || key(name, previous) !== key(name, next)) {
      await this.forget(name, previous)
    } else if (next.enabled === false) {
      this.cancel(name)
    }
  }
  private grant(name: string, config: Remote) {
    return this.all()[key(name, config)]
  }
  generation(name: string, config: Remote) {
    return this.grant(name, config)?.generation
  }
  authorized(name: string, config: Remote) {
    return Boolean(this.grant(name, config))
  }
  expired(name: string, config: Remote) {
    return this.invalid.has(key(name, config))
  }
  pending(name: string) {
    const attempt = this.attempts.get(name)
    return attempt ? (attempt.url ? "waiting" : "starting") : undefined
  }
  async reopen(name: string) {
    const url = this.attempts.get(name)?.url
    if (!url) return false
    await this.host.open(url)
    return true
  }
  cancel(name: string) {
    const attempt = this.attempts.get(name)
    if (!attempt) return
    this.attempts.delete(name)
    attempt.signal.abort()
    McpOAuthCallback.cancelPending(name)
  }
  close() {
    this.stopped = true
    for (const name of this.attempts.keys()) this.cancel(name)
    return McpOAuthCallback.stop()
  }
  private mutate(id: string, change: (current: Grant | undefined) => Grant | undefined) {
    const task = this.mutations.then(async () => {
      if (this.stopped) throw new Error("MCP runtime stopped")
      const all = this.all()
      const value = change(all[id])
      if (value) all[id] = value
      else delete all[id]
      await this.host.write(Object.keys(all).length ? JSON.stringify(all) : undefined)
    })
    this.mutations = task.catch(() => {})
    return task
  }
  async forget(name: string, config: Remote) {
    this.cancel(name)
    const id = key(name, config)
    this.invalid.delete(id)
    this.challenges.delete(id)
    await this.mutate(id, () => undefined)
  }

  private async discover(name: string, config: Remote, signal?: AbortSignal, stored?: Grant) {
    const url = safe(new URL(config.url), true)
    const loopback = url.protocol === "http:"
    const fetchFn = (input: string | URL, init?: RequestInit) => {
      const signals = [AbortSignal.timeout(15000)]
      if (signal) signals.push(signal)
      if (init?.signal) signals.push(init.signal)
      return fetch(safe(new URL(input), loopback), { ...init, signal: AbortSignal.any(signals), redirect: "error" })
    }
    const challenge = this.challenges.get(key(name, config))
    const resourceMetadataUrl = stored?.metadataUrl ? new URL(stored.metadataUrl) : challenge?.resourceMetadataUrl
    const {
      authorizationServerUrl,
      authorizationServerMetadata: metadata,
      resourceMetadata,
    } = await sdk.discoverOAuthServerInfo(url, { resourceMetadataUrl, fetchFn })
    const issuer = safe(new URL(authorizationServerUrl), loopback)
    if (
      !metadata ||
      new URL(metadata.issuer).href !== issuer.href ||
      !metadata.code_challenge_methods_supported?.includes("S256")
    )
      throw new Error("Invalid OAuth server metadata")
    safe(new URL(metadata.authorization_endpoint), loopback)
    safe(new URL(metadata.token_endpoint), loopback)
    const resource = resourceMetadata ? new URL(resourceMetadata.resource) : undefined
    if (
      resource &&
      (resource.origin !== url.origin || !(url.pathname + "/").startsWith(resource.pathname.replace(/\/$/, "") + "/"))
    )
      throw new Error("Invalid OAuth resource")
    if (
      stored &&
      (stored.issuer !== issuer.href ||
        stored.endpoint !== metadata.token_endpoint ||
        stored.resource !== resource?.href)
    )
      throw new LoginRequired()
    const scope = (config.oauth || {}).scope || challenge?.scope || resourceMetadata?.scopes_supported?.join(" ")
    return { issuer, metadata, resource, scope, fetchFn, metadataUrl: resourceMetadataUrl?.href }
  }

  async login(name: string, config: Remote, mode: Registration) {
    if (this.stopped || this.attempts.size) throw new Error("OAuth login is unavailable")
    const attempt: Attempt = { signal: new AbortController() }
    const signal = attempt.signal.signal
    this.attempts.set(name, attempt)
    try {
      const { issuer, metadata, resource, scope, fetchFn, metadataUrl } = await this.discover(name, config, signal)
      const options = config.oauth || {}
      const redirectUrl = new URL(options.redirectUri || callback)
      if (
        redirectUrl.protocol !== "http:" ||
        !["127.0.0.1", "localhost"].includes(redirectUrl.hostname) ||
        !redirectUrl.port ||
        redirectUrl.username ||
        redirectUrl.password ||
        redirectUrl.search ||
        redirectUrl.hash
      )
        throw new Error("Invalid OAuth callback")
      const choice = registration(mode, {
        clientId: options.clientId,
        cimd: this.host.clientMetadataUrl,
        supportsCimd: metadata.client_id_metadata_document_supported === true,
        dcr: !!metadata.registration_endpoint,
      })
      if (!choice) throw new LoginRequired(true)
      const state = randomBytes(32).toString("hex")
      if (choice === this.host.clientMetadataUrl) safe(new URL(choice))
      const client: OAuthClientInformationMixed =
        choice === dynamicRegistration
          ? await sdk.registerClient(issuer, {
              metadata,
              fetchFn,
              clientMetadata: {
                client_name: "MiMo Desktop",
                redirect_uris: [redirectUrl.href],
                grant_types: ["authorization_code", "refresh_token"],
                response_types: ["code"],
                token_endpoint_auth_method: "none",
                scope,
              },
            })
          : {
              client_id: choice,
              ...(choice === options.clientId && options.clientSecret ? { client_secret: options.clientSecret } : {}),
            }
      const { authorizationUrl, codeVerifier } = await sdk.startAuthorization(issuer, {
        metadata,
        clientInformation: client,
        state,
        redirectUrl,
        resource,
        scope,
      })
      signal.throwIfAborted()
      await McpOAuthCallback.ensureRunning(redirectUrl.href)
      signal.throwIfAborted()
      const pending = McpOAuthCallback.waitForCallback(state, name)
      attempt.url = authorizationUrl.href
      // The OS can refuse the first open. Keep the same PKCE attempt available for a manual retry.
      void this.host.open(attempt.url).catch(() => {})
      const authorizationCode = await pending
      attempt.url = undefined
      signal.throwIfAborted()
      const tokens = await sdk.exchangeAuthorization(issuer, {
        metadata,
        clientInformation: client,
        authorizationCode,
        codeVerifier,
        redirectUri: redirectUrl,
        resource,
        fetchFn,
      })
      const id = key(name, config)
      const generation = randomBytes(16).toString("hex")
      await this.mutate(id, () => {
        signal.throwIfAborted()
        return withTokens(
          {
            client,
            tokens,
            generation,
            issuer: issuer.href,
            endpoint: metadata.token_endpoint,
            resource: resource?.href,
            metadataUrl,
          },
          tokens,
        )
      })
      if (signal.aborted) {
        await this.mutate(id, (current) => (current?.generation === generation ? undefined : current))
        signal.throwIfAborted()
      }
      this.invalid.delete(id)
    } finally {
      if (this.attempts.get(name) === attempt) this.cancel(name)
      // Release the loopback port for the next desktop or plugin login.
      if (!this.attempts.size) await McpOAuthCallback.stop()
    }
  }

  private refresh(name: string, config: Remote, grant: Grant) {
    const id = key(name, config)
    const flight = id + ":" + grant.generation
    const pending = this.refreshes.get(flight)
    if (pending) return pending
    const task = this.rotate(name, config, grant).finally(() => this.refreshes.delete(flight))
    this.refreshes.set(flight, task)
    return task
  }
  private async rotate(name: string, config: Remote, grant: Grant) {
    const id = key(name, config)
    const current = this.grant(name, config)
    if (!current || current.generation !== grant.generation) throw new LoginRequired()
    if (current.tokens.access_token !== grant.tokens.access_token) return current
    try {
      if (!grant.tokens.refresh_token) throw new LoginRequired()
      const { issuer, metadata, resource, fetchFn } = await this.discover(name, config, undefined, grant)
      const tokens = await sdk.refreshAuthorization(issuer, {
        metadata,
        resource,
        fetchFn,
        clientInformation: grant.client,
        refreshToken: grant.tokens.refresh_token,
      })
      const next = withTokens(grant, tokens)
      await this.mutate(id, (latest) => {
        if (latest?.generation !== grant.generation || latest.tokens.refresh_token !== grant.tokens.refresh_token)
          throw new LoginRequired()
        return next
      })
      return next
    } catch (error) {
      if (
        !(error instanceof LoginRequired) &&
        !["invalid_grant", "invalid_client", "unauthorized_client"].includes(
          (error as { errorCode?: string }).errorCode ?? "",
        )
      )
        throw new Error("OAuth refresh unavailable")
      await this.mutate(id, (latest) => {
        if (latest?.generation !== grant.generation || latest.tokens.access_token !== grant.tokens.access_token)
          return latest
        this.invalid.add(id)
        return undefined
      })
      throw new LoginRequired()
    }
  }

  transport(name: string, config: Remote) {
    const generation = this.generation(name, config)
    return async (input: string | URL, init?: RequestInit) => {
      const id = key(name, config)
      let grant = this.grant(name, config)
      if (generation !== grant?.generation) throw new LoginRequired()
      if (grant?.expires && grant.expires <= Date.now() + 5000) grant = await this.refresh(name, config, grant)
      const send = (active?: Grant) => {
        const headers = new Headers(init?.headers)
        if (active) {
          if (active.generation !== generation || this.generation(name, config) !== generation)
            throw new LoginRequired()
          if (new URL(input).origin !== new URL(config.url).origin) throw new Error("Invalid MCP origin")
          headers.set("Authorization", "Bearer " + active.tokens.access_token)
        }
        return fetch(input, { ...init, headers, redirect: "error" })
      }
      const response = await send(grant)
      if (response.status !== 401) return response
      this.challenges.set(id, sdk.extractWWWAuthenticateParams(response))
      await response.body?.cancel()
      if (!grant) {
        if (this.invalid.has(id)) throw new LoginRequired()
        const { metadata } = await this.discover(name, config, init?.signal ?? undefined)
        const choice = registration("auto", {
          clientId: (config.oauth || {}).clientId,
          cimd: this.host.clientMetadataUrl,
          supportsCimd: metadata.client_id_metadata_document_supported === true,
          dcr: !!metadata.registration_endpoint,
        })
        throw new LoginRequired(!choice)
      }
      const next = await this.refresh(name, config, grant)
      // Never repeat a tool invocation, even if an upstream server rejected it with 401.
      if (init?.method === "POST") {
        const request = typeof init.body === "string" ? JSON.parse(init.body) : undefined
        if (!["initialize", "tools/list", "resources/list", "prompts/list"].includes(request?.method))
          throw new Error("OAuth refreshed. Retry the tool explicitly.")
      }
      const retried = await send(next)
      if (retried.status !== 401) return retried
      await retried.body?.cancel()
      await this.mutate(id, (current) => {
        if (current?.generation !== next.generation || current.tokens.access_token !== next.tokens.access_token)
          return current
        this.invalid.add(id)
        return undefined
      })
      throw new LoginRequired()
    }
  }
}
