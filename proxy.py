#!/usr/bin/env python3
"""
Minimal HTTP/1.1 relay for Codex behind an HTTP/2-hostile inspecting proxy.

    Codex  --(cleartext HTTP/1.1, loopback)-->  this relay
           --(HTTPS, HTTP/1.1 only, via corp proxy CONNECT)-->  api.openai.com

aiohttp's client is HTTP/1.1-only, so the upstream TLS leg can never negotiate
h2 -- which is exactly the leg your inspecting proxy is breaking. The loopback
leg is plaintext, so Codex never does ALPN and you need no extra CA trust.

USAGE
-----
    pip install aiohttp

    # Terminal 1 -- run the relay, give it the corp proxy for ITS upstream:
    export RELAY_PROXY=http://corp-proxy:8080      # or http://user:pass@corp-proxy:8080
    python codex_h1_relay.py                        # listens on 127.0.0.1:8788

    # Terminal 2 -- run Codex with the proxy vars OUT of the way so the
    # loopback call doesn't get sent through the corp proxy:
    unset HTTPS_PROXY HTTP_PROXY https_proxy http_proxy
    codex ...

Point Codex at it in ~/.codex/config.toml:
    openai_base_url = "http://127.0.0.1:8788/v1"
(or: export OPENAI_BASE_URL=http://127.0.0.1:8788/v1)

ENV KNOBS
---------
    RELAY_PROXY     upstream proxy URL (falls back to HTTPS_PROXY). Omit for direct.
    RELAY_UPSTREAM  origin to forward to       (default https://api.openai.com)
    RELAY_HOST      listen host                (default 127.0.0.1)
    RELAY_PORT      listen port                (default 8788)
    RELAY_INSECURE  set to 1 to skip upstream TLS verification (otherwise the
                    system trust store is used -- which already has your corp CA)
"""
import os
import ssl
from aiohttp import web, ClientSession, ClientTimeout, BasicAuth

UPSTREAM = os.environ.get("RELAY_UPSTREAM", "https://api.openai.com").rstrip("/")
LISTEN_HOST = os.environ.get("RELAY_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("RELAY_PORT", "8788"))

# Hop-by-hop headers must not be forwarded in either direction; Host and
# Content-Length are recomputed by the client from the URL and body.
HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
}

# Upstream proxy + optional embedded credentials.
PROXY = os.environ.get("RELAY_PROXY") or os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
PROXY_AUTH = None
if PROXY and "@" in PROXY.split("//", 1)[-1]:
    rest = PROXY.split("//", 1)[1]
    creds, host = rest.split("@", 1)
    user, _, pw = creds.partition(":")
    PROXY_AUTH = BasicAuth(user, pw)
    PROXY = PROXY.split("//", 1)[0] + "//" + host

# Transparent byte pipe: use the system CA bundle (your corp CA is already in
# it, since every other HTTPS app on this box works through the proxy).
SSL_CTX = False if os.environ.get("RELAY_INSECURE") == "1" else ssl.create_default_context()


async def handle(request: web.Request) -> web.StreamResponse:
    body = await request.read()
    fwd_headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
    url = UPSTREAM + request.rel_url.raw_path_qs  # preserve encoded path + query

    session: ClientSession = request.app["session"]
    async with session.request(
        request.method, url,
        headers=fwd_headers,
        data=body or None,
        proxy=PROXY,
        proxy_auth=PROXY_AUTH,
        ssl=SSL_CTX,
        allow_redirects=False,
    ) as upstream:
        resp = web.StreamResponse(status=upstream.status)
        for k, v in upstream.headers.items():
            if k.lower() not in HOP:
                resp.headers[k] = v
        await resp.prepare(request)
        # Stream chunks straight through so SSE tokens arrive incrementally.
        async for chunk in upstream.content.iter_any():
            await resp.write(chunk)
        await resp.write_eof()
        return resp


async def on_startup(app: web.Application) -> None:
    # auto_decompress=False keeps Content-Encoding consistent with the bytes.
    # total=None: agentic turns can be long; sock_read guards true idle hangs.
    app["session"] = ClientSession(
        timeout=ClientTimeout(total=None, sock_read=600),
        auto_decompress=False,
    )


async def on_cleanup(app: web.Application) -> None:
    await app["session"].close()


def make_app() -> web.Application:
    app = web.Application(client_max_size=64 * 1024 * 1024)
    app.router.add_route("*", "/{tail:.*}", handle)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


if __name__ == "__main__":
    print(f"relay  http://{LISTEN_HOST}:{LISTEN_PORT}  ->  {UPSTREAM}  "
          f"(proxy={PROXY or 'none'}, HTTP/1.1 only)")
    web.run_app(make_app(), host=LISTEN_HOST, port=LISTEN_PORT, print=None)
