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
        if (r.lastError) log('error: ' + r.lastError);
    });
}

chrome.storage.local.get(['poolGatewayUrl'], (r) => {
    $('gateway').value = (r && r.poolGatewayUrl) || 'ws://127.0.0.1:9254';
});

$('save').addEventListener('click', () => {
    const url = $('gateway').value.trim();
    chrome.runtime.sendMessage({ type: 'pool-gateway-set', url }, () => {
        log('gateway set: ' + url);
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

refresh();
setInterval(refresh, 2000);
