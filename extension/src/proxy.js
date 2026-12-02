/*
 * proxy.js - HTTP request/response engine over a POOL session
 *
 * The browser extension routes HTTP traffic through POOL without any
 * kernel module. The service worker intercepts fetches (via
 * declarativeNetRequest or fetch forwarding from the offscreen/page
 * context), serializes each HTTP request as an origin-form request,
 * sends it over the POOL session on a dedicated channel, and streams
 * the response bytes back.
 *
 * Framing over POOL DATA (channel 1 = HTTP):
 *   The POOL session itself provides authentication + encryption +
 *   integrity + replay protection; HTTP is carried as raw bytes on
 *   the channel — same model as pool_bridge's TCP↔POOL proxying.
 */

'use strict';

import { PoolClient } from './pool-client.js';

const HTTP_CHANNEL = 1;
const CONNECT_TIMEOUT_MS = 30000;

/**
 * HTTP/1.1 request serializer.
 * Generates origin-form request with Host header (like a proxy's
 * absolute-form → origin-form conversion).
 */
export function serializeRequest(method, url, headers, body) {
    const u = new URL(url);
    let req = method + ' ' + u.pathname + (u.search || '') + ' HTTP/1.1\r\n';
    const h = new Headers(headers || {});
    if (!h.has('host'))
        req += 'host: ' + u.host + '\r\n';
    for (const [k, v] of h.entries()) {
        if (k.toLowerCase() === 'host')
            req += 'host: ' + v + '\r\n';
        else
            req += k.toLowerCase() + ': ' + v + '\r\n';
    }
    if (body && body.length > 0 && !h.has('content-length'))
        req += 'content-length: ' + body.length + '\r\n';
    req += 'connection: close\r\n';
    req += '\r\n';
    const head = new TextEncoder().encode(req);
    return body && body.length ? concatBytes(head, body) : head;
}

function concatBytes(a, b) {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

/**
 * Parse an HTTP/1.1 response from a byte stream.
 * Resolves { status, statusText, headers, body: Uint8Array, raw } once
 * headers are complete AND body is complete per Content-Length/chunked/
 * connection-close rules.
 */
export async function parseResponse(reader) {
    /* accumulate until \r\n\r\n */
    const headBuf = [];
    let headBytes = new Uint8Array(0);
    while (true) {
        const idx = findDoubleCRLF(headBytes);
        if (idx !== -1)
            break;
        const chunk = await reader();
        if (!chunk || chunk.length === 0)
            throw new Error('response stream ended before headers');
        const nb = new Uint8Array(headBytes.length + chunk.length);
        nb.set(headBytes, 0);
        nb.set(chunk, headBytes.length);
        headBytes = nb;
    }
    const headerEnd = findDoubleCRLF(headBytes);
    const headText = new TextDecoder().decode(
        headBytes.subarray(0, headerEnd));
    const rest = headBytes.subarray(headerEnd + 4);

    const lines = headText.split('\r\n');
    const statusLine = lines[0] || '';
    const m = /^HTTP\/1\.[01] (\d+)(?: (.*))?$/.exec(statusLine);
    if (!m)
        throw new Error('bad status line: ' + statusLine);
    const status = parseInt(m[1], 10);
    const statusText = (m[2] || '').trim();

    const headers = [];
    let contentLength = -1;
    let chunked = false;
    for (let i = 1; i < lines.length; i++) {
        const line = lines[i];
        if (!line) continue;
        const ci = line.indexOf(':');
        if (ci === -1) continue;
        const name = line.slice(0, ci).trim().toLowerCase();
        const value = line.slice(ci + 1).trim();
        headers.push([name, value]);
        if (name === 'content-length')
            contentLength = parseInt(value, 10);
        if (name === 'transfer-encoding' && value.toLowerCase().includes('chunked'))
            chunked = true;
    }

    /* read body to completion (connection: close semantics from our
     * serialized request mean the server closes after the response) */
    let body = rest;
    if (chunked) {
        body = await readChunked(reader, rest, findDoubleCRLF, readMore);
    } else if (contentLength >= 0) {
        while (body.length < contentLength) {
            const chunk = await reader();
            if (!chunk || chunk.length === 0) break;
            body = concatBytes(body, chunk);
        }
    } else {
        /* read until stream close */
        for (;;) {
            const chunk = await reader();
            if (!chunk || chunk.length === 0) break;
            body = concatBytes(body, chunk);
        }
    }

    return { status, statusText, headers, body };
}

async function readChunked(reader, initial, findDoubleCRLF) {
    let buf = initial;
    const parts = [];
    for (;;) {
        /* parse "SIZE\r\n" */
        let lineEnd = findCRLF(buf);
        while (lineEnd === -1) {
            const chunk = await reader();
            if (!chunk || chunk.length === 0)
                throw new Error('chunked stream ended early');
            buf = concatBytes(buf, chunk);
            lineEnd = findCRLF(buf);
        }
        const sizeText = new TextDecoder().decode(buf.subarray(0, lineEnd));
        const size = parseInt(sizeText.trim().split(';')[0], 16);
        if (Number.isNaN(size))
            throw new Error('bad chunk size: ' + sizeText);
        buf = buf.subarray(lineEnd + 2);
        if (size === 0) {
            /* trailers until CRLF */
            while (findDoubleCRLF(buf) === -1) {
                const chunk = await reader();
                if (!chunk || chunk.length === 0) break;
                buf = concatBytes(buf, chunk);
            }
            return concatAll(parts);
        }
        while (buf.length < size + 2) {
            const chunk = await reader();
            if (!chunk || chunk.length === 0)
                throw new Error('chunked stream ended early');
            buf = concatBytes(buf, chunk);
        }
        parts.push(buf.subarray(0, size));
        buf = buf.subarray(size + 2); /* skip trailing CRLF */
    }
}

function readMore() { /* placeholder, unused */ }

function findCRLF(buf) {
    for (let i = 0; i < buf.length - 1; i++) {
        if (buf[i] === 13 && buf[i + 1] === 10)
            return i;
    }
    return -1;
}

function findDoubleCRLF(buf) {
    outer:
    for (let i = 0; i < buf.length - 3; i++) {
        if (buf[i] === 13 && buf[i + 1] === 10 &&
            buf[i + 2] === 13 && buf[i + 3] === 10)
            return i;
    }
    return -1;
}

function concatAll(parts) {
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
        out.set(p, off);
        off += p.length;
    }
    return out;
}

/**
 * PoolHttpSession — one POOL session dedicated to HTTP proxying.
 *
 * Exposes a fetch()-like interface:
 *   const session = new PoolHttpSession({ url, expectAddr, verifyPeer });
 *   await session.connect();
 *   const resp = await session.fetch(input, init);
 * expectAddr / verifyPeer are passed to PoolClient: the gateway must prove
 * its POOL address before the session exists.
 */
export class PoolHttpSession {
    constructor(opts) {
        if (!opts || !opts.url)
            throw new Error('gateway url required');
        this.gatewayUrl = opts.url;
        this.expectAddr = opts.expectAddr || null;
        this.verifyPeer = opts.verifyPeer || null;
        this.session = null;
        this.rxQueue = [];
        this.rxWaiters = [];
    }

    async connect() {
        const session = new PoolClient({
            url: this.gatewayUrl,
            channel: HTTP_CHANNEL,
            expectAddr: this.expectAddr,
            verifyPeer: this.verifyPeer,
        });
        session.onData = (channel, bytes) => this._onData(bytes);
        await session.connect();
        this.session = session;
        return this;
    }

    /** Internal: POOL data arrived → wake stream reader. */
    _onData(bytes) {
        if (this.rxWaiters.length > 0) {
            const w = this.rxWaiters.shift();
            w(bytes);
        } else {
            this.rxQueue.push(bytes);
        }
    }

    /** Read next chunk of the HTTP byte stream (resolves Uint8Array). */
    _readChunk() {
        if (this.rxQueue.length > 0)
            return Promise.resolve(this.rxQueue.shift());
        return new Promise((resolve) => {
            this.rxWaiters.push(resolve);
        });
    }

    /**
     * fetch()-compatible method over POOL.
     * @param {Request|URL|string} input
     * @param {Object} init
     */
    async fetch(input, init) {
        if (!this.session || !this.session.established)
            throw new Error('POOL session not established');
        const req = input instanceof Request ? input : new Request(input, init);
        const method = (init && init.method) || req.method;
        const headers = req.headers;
        const body = await serializeBody(method, req);

        const serialized = serializeRequest(method, req.url, headers, body);
        await this.session.send(serialized, HTTP_CHANNEL);

        const response = await parseResponse(() => this._readChunk());
        return new Response(response.body, {
            status: response.status,
            statusText: response.statusText,
            headers: response.headers,
        });
    }

    async close() {
        if (this.session) {
            await this.session.close();
            this.session = null;
        }
        /* fail any pending readers */
        for (const w of this.rxWaiters) w(new Uint8Array(0));
        this.rxWaiters = [];
    }

    get stats() {
        return this.session ? this.session.stats : null;
    }

    /* The gateway's verified identity: { addr, aid, sn, addrHex, aidHex } */
    get peer() {
        return this.session ? this.session.peer : null;
    }
}

async function serializeBody(method, req) {
    if (method === 'GET' || method === 'HEAD')
        return null;
    try {
        const buf = await req.arrayBuffer();
        return new Uint8Array(buf);
    } catch (_) {
        return null;
    }
}
