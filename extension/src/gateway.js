/*
 * gateway.js - POOL transport over WebSocket
 *
 * The extension cannot open raw TCP sockets. It carries the POOL byte
 * stream (identical framing to the kernel's TCP overlay transport) over
 * a binary WebSocket to a POOL gateway (pool_bridge pool2tcp-style
 * component, or any WS-to-POOL forwarder).
 *
 * Wire format over WS (binary):
 *   1-byte control frame:
 *     0x01 = DATA  : payload = raw POOL protocol bytes
 *                     (each message is a chunk of the sequential POOL
 *                      stream — header+payload are NOT split across
 *                      control frames; chunk sizes are whatever the
 *                      gateway buffers)
 *     0x02 = CLOSE : clean close notification
 *     0x03 = ERROR : UTF-8 error text
 *
 * The POOL byte stream is byte-identical to what the kernel writes to
 * its TCP socket — a gateway can forward bytes unmodified.
 *
 * Reassembly: the stream is sequential, so the receiver just
 * concatenates chunks and feeds them to the POOL packet parser.
 */

'use strict';

import { POOL_HEADER_SIZE, concatBytes, toHex } from './pool-proto.js';

export const WS_CTRL_DATA = 0x01;
export const WS_CTRL_CLOSE = 0x02;
export const WS_CTRL_ERROR = 0x03;

/**
 * Transport-facing callbacks:
 *   onPktBytes(bytes)  — called with each complete POOL packet
 *   onClose(reason)
 *   onError(err)
 */
export class PoolGateway {
    constructor(url) {
        this.url = url;
        this.ws = null;
        this.open = false;
        this.streamBuf = new Uint8Array(0);
        this.rxBytes = 0;
        this.txBytes = 0;
        this.onPktBytes = null;
        this.onClose = null;
        this.onError = null;
        this._opening = null;
    }

    /** Connect the WebSocket. Resolves when ready. */
    connect(timeoutMs = 15000) {
        if (this._opening)
            return this._opening;
        this._opening = new Promise((resolve, reject) => {
            let settled = false;
            const ws = new WebSocket(this.url);
            ws.binaryType = 'arraybuffer';
            this.ws = ws;

            const timer = setTimeout(() => {
                if (!settled) {
                    settled = true;
                    try { ws.close(); } catch (_) {}
                    reject(new Error('gateway connect timeout'));
                }
            }, timeoutMs);

            ws.onopen = () => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                this.open = true;
                resolve();
            };
            ws.onclose = (ev) => {
                const wasOpen = this.open;
                this.open = false;
                this._opening = null;
                if (!settled) {
                    settled = true;
                    clearTimeout(timer);
                    reject(new Error(
                        'gateway closed during connect: code ' + ev.code));
                    return;
                }
                if (wasOpen && this.onClose) {
                    this.onClose('gateway closed: code ' + ev.code);
                }
            };
            ws.onerror = () => {
                if (!settled) {
                    settled = true;
                    clearTimeout(timer);
                    reject(new Error('gateway WebSocket error'));
                } else if (this.onError) {
                    this.onError(new Error('gateway WebSocket error'));
                }
            };
            ws.onmessage = (ev) => this._onMessage(ev);
        });
        return this._opening;
    }

    _onMessage(ev) {
        if (!(ev.data instanceof ArrayBuffer)) {
            if (this.onError)
                this.onError(new Error('non-binary gateway frame'));
            return;
        }
        const frame = new Uint8Array(ev.data);
        if (frame.length < 1)
            return;
        const ctrl = frame[0];
        const body = frame.subarray(1);

        if (ctrl === WS_CTRL_DATA) {
            this._feedStream(body);
        } else if (ctrl === WS_CTRL_CLOSE) {
            if (this.onClose) {
                this.onClose('gateway sent CLOSE');
            }
            this._shutdown();
        } else if (ctrl === WS_CTRL_ERROR) {
            const msg = new TextDecoder().decode(body);
            if (this.onError)
                this.onError(new Error('gateway error: ' + msg));
        } else {
            if (this.onError)
                this.onError(new Error('unknown control byte ' + ctrl));
        }
    }

    /** Append bytes to the POOL byte stream and emit complete packets. */
    _feedStream(chunk) {
        if (!chunk || chunk.length === 0)
            return;
        this.rxBytes += chunk.length;
        this.streamBuf = this.streamBuf.length === 0
            ? new Uint8Array(chunk)
            : concatBytes(this.streamBuf, chunk);

        this._drain();
    }

    /**
     * Parse complete POOL packets from the head of streamBuf.
     * Header gives payload_len; total = 80 + payload_len.
     */
    _drain() {
        for (;;) {
            if (this.streamBuf.length < POOL_HEADER_SIZE)
                return;
            const payloadLen = (this.streamBuf[44] << 8) |
                                this.streamBuf[45];
            const total = POOL_HEADER_SIZE + payloadLen;
            if (this.streamBuf.length < total)
                return;
            const pkt = this.streamBuf.subarray(0, total);
            if (this.onPktBytes) {
                try {
                    this.onPktBytes(pkt);
                } catch (e) {
                    if (this.onError)
                        this.onError(e);
                }
            }
            this.streamBuf = this.streamBuf.slice(total);
        }
    }

    /** Send raw POOL bytes (a whole packet) to the gateway. */
    sendPktBytes(bytes) {
        if (!this.open || !this.ws || this.ws.readyState !== 1)
            throw new Error('gateway not open');
        const frame = new Uint8Array(1 + bytes.length);
        frame[0] = WS_CTRL_DATA;
        frame.set(bytes, 1);
        this.txBytes += bytes.length;
        this.ws.send(frame);
    }

    /** Notify the gateway we are closing the session. */
    notifyClose() {
        if (this.open && this.ws && this.ws.readyState === 1) {
            this.ws.send(new Uint8Array([WS_CTRL_CLOSE]));
        }
    }

    _shutdown() {
        this.open = false;
        if (this.ws) {
            try { this.ws.close(); } catch (_) {}
            this.ws = null;
        }
        this.streamBuf = new Uint8Array(0);
    }

    close() {
        this.notifyClose();
        this._shutdown();
    }

    get stats() {
        return { rx: this.rxBytes, tx: this.txBytes };
    }
}
