const $ = (id) => document.getElementById(id);
const log = (s) => {
    const el = $('log');
    el.textContent = (el.textContent + '\n' + s).slice(-2000);
    el.scrollTop = el.scrollHeight;
};

function fmtBytes(n) {
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
    return n + ' B';
}

function shortAddr(hex) {
    return hex ? hex.slice(0, 12) + '…' + hex.slice(-8) : '—';
}

function showIdentity(r) {
    const id = r.identity;
    if (id) {
        $('peer').textContent = shortAddr(id.addr);
        $('peer').title = id.addr + '\nAID ' + id.aid;
        $('peer').className = 'ok';
        $('sn').textContent = String(id.sn);
        $('trust').textContent = id.user ? 'matches the address you set'
            : id.firstUse ? 'pinned now (first use)' : 'matches its pin';
        return;
    }
    $('peer').textContent = r.pin ? 'pinned ' + shortAddr(r.pin.addr) : '—';
    $('peer').title = r.pin ? r.pin.addr : '';
    $('peer').className = 'dim';
    $('sn').textContent = '—';
    $('trust').textContent = r.pin ? (r.pin.user ? 'set by you' : 'first use') : 'not pinned yet';
}

function refresh() {
    chrome.runtime.sendMessage({ type: 'pool-status' }, (r) => {
        if (!r) return;
        $('status').textContent = r.connected ? 'ESTABLISHED' : 'disconnected';
        $('status').className = r.connected ? 'ok' : 'err';
        $('session').textContent = r.stats ? r.stats.sessionId.slice(0, 16) : '—';
        if (r.stats) {
            $('bytes').textContent =
                fmtBytes(r.stats.bytesSent) + ' / ' + fmtBytes(r.stats.bytesRecv);
            $('rtt').textContent = r.stats.rttNs > 0 ?
                (r.stats.rttNs / 1e6).toFixed(1) + ' ms' : '—';
            $('errors').textContent = r.stats.errors;
        } else {
            $('bytes').textContent = '—';
            $('rtt').textContent = '—';
        }
        showIdentity(r);
        if (r.lastError) log('error: ' + r.lastError);
    });
}

chrome.storage.local.get(['poolGatewayUrl'], (r) => {
    $('gateway').value = (r && r.poolGatewayUrl) || 'ws://127.0.0.1:9254';
});

$('save').addEventListener('click', () => {
    const url = $('gateway').value.trim();
    const address = $('address').value.trim();
    chrome.runtime.sendMessage({ type: 'pool-gateway-set', url, address }, (r) => {
        if (r && r.ok === false) {
            log('not saved: ' + r.error);
            return;
        }
        log('gateway set: ' + url + (address ? ' (must prove ' + shortAddr(address) + ')' : ''));
        $('address').value = '';
        setTimeout(refresh, 500);
        setTimeout(refresh, 3000);
    });
});

$('reset').addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'pool-reset' }, () => {
        log('session reset');
        setTimeout(refresh, 500);
    });
});

$('forget').addEventListener('click', () => {
    const url = $('gateway').value.trim();
    chrome.runtime.sendMessage({ type: 'pool-pin-forget', url }, (r) => {
        log(r && r.ok ? 'pin forgotten for ' + url + ': the next connection pins again'
                      : 'could not forget pin: ' + (r && r.error));
        setTimeout(refresh, 500);
    });
});

refresh();
setInterval(refresh, 2000);
