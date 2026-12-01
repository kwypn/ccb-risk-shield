/* ============================================================================
 * ccb_po_scrub.js  —— 建行生活 埋点风控裁剪（Loon / Surge 通用脚本）
 * ----------------------------------------------------------------------------
 * 作用对象:  https://touch.ccb.com/po   (POST，埋点批量上报)
 * 目标:      从 d= 参数里剔除 event_id == "app_risk_result" 的条目
 *            —— 这条埋点携带 everisk SDK 的本地自检结果
 *               (root / vpnProxy / httpProxy / frida / riskFrame ...)，
 *               是 004「环境异常」的唯一服务端数据源。
 *
 * 数据格式:  d = URLEncode x1~x3 ( base64( gzip( JSON ) ) )
 *
 * 处理策略:
 *   1) 能解开 gzip  -> 精确删除 app_risk_result 条目，重新压缩回填，请求照常发出
 *   2) 解不开       -> 按 CFG.fallback 处理：
 *        'drop'  伪造 200 空响应，整条丢弃（默认，埋点全丢但服务端拿不到风险值）
 *        'pass'  原样放行（只记日志，用于先观察再下手）
 *
 * Loon 安装: 由 CCBRiskShield.plugin 引用，无需单独配置
 * ==========================================================================*/

const CFG = {
    dropEventIds: ['app_risk_result'],
    fallback: 'drop',      // 'drop' | 'pass'
    fakeSuccess: true,     // 丢弃时伪造 200，避免 SDK 判定上报失败后重试放大
    verbose: true,         // Loon 日志里打印处理结果
    notify: false          // 每次处理都弹通知（调试用，平时关）
};

/* ----------------------------- 工具函数 ---------------------------------- */

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function b64ToBytes(s) {
    s = String(s).replace(/[^A-Za-z0-9+/]/g, '');
    const out = [];
    let buf = 0, bits = 0;
    for (let i = 0; i < s.length; i++) {
        const v = B64.indexOf(s[i]);
        if (v < 0) continue;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push((buf >> bits) & 0xff);
        }
    }
    return new Uint8Array(out);
}

function bytesToB64(u8) {
    let out = '';
    for (let i = 0; i < u8.length; i += 3) {
        const b0 = u8[i], b1 = u8[i + 1], b2 = u8[i + 2];
        out += B64[b0 >> 2];
        out += B64[((b0 & 3) << 4) | ((b1 === undefined ? 0 : b1) >> 4)];
        out += b1 === undefined ? '=' : B64[((b1 & 15) << 2) | ((b2 === undefined ? 0 : b2) >> 6)];
        out += b2 === undefined ? '=' : B64[b2 & 63];
    }
    return out;
}

function isGzip(u8) {
    return u8.length > 2 && u8[0] === 0x1f && u8[1] === 0x8b;
}

function bytesToStr(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    try { return decodeURIComponent(escape(s)); } catch (e) { return s; }
}

function strToBytes(str) {
    const enc = unescape(encodeURIComponent(str));
    const u8 = new Uint8Array(enc.length);
    for (let i = 0; i < enc.length; i++) u8[i] = enc.charCodeAt(i);
    return u8;
}

/* 能力探测：Loon 不同版本对 $utils 的暴露不一样 */
function ungzip(u8) {
    try {
        if (typeof $utils !== 'undefined' && typeof $utils.ungzip === 'function') {
            const r = $utils.ungzip(u8);
            return r instanceof Uint8Array ? bytesToStr(r) : String(r);
        }
    } catch (e) {}
    return null;
}

function gzip(str) {
    try {
        if (typeof $utils !== 'undefined' && typeof $utils.gzip === 'function') {
            const r = $utils.gzip(str);
            return r instanceof Uint8Array ? r : strToBytes(String(r));
        }
    } catch (e) {}
    return null;
}

function log(msg) {
    if (!CFG.verbose) return;
    try { console.log('[CCB-RISK] ' + msg); } catch (e) {}
}

function notify(msg) {
    if (!CFG.notify) return;
    try { $notification.post('建行风控裁剪', '', msg); } catch (e) {}
}

function fakeOk() {
    if (!CFG.fakeSuccess) return $done({});
    $done({
        response: {
            status: 200,
            headers: { 'Content-Type': 'application/json;charset=UTF-8' },
            body: '{"code":"000000","message":"success","data":{}}'
        }
    });
}

/* --------------------------- d 参数解析 ---------------------------------- */

/* 从 body 里取 d=，可能被 URL 编码 1~3 层 */
function extractD(body) {
    const m = /(?:^|&)d=([^&]*)/.exec(body);
    if (!m) return null;
    return m[1];
}

/* 逐层剥 URL 编码，直到能解出 gzip 或明文 JSON。
 * layers = 成功时已经剥掉的编码层数，用于原样重建。 */
function decodeD(raw) {
    let v = raw;
    let layers = 0;
    for (let i = 0; i < 6; i++) {
        const bytes = b64ToBytes(v.replace(/ /g, '+'));   // 有的实现把 + 写成空格
        if (bytes.length > 2) {
            if (isGzip(bytes)) {
                const txt = ungzip(bytes);
                if (txt) return { kind: 'gzip', text: txt, layers: layers };
            } else {
                const txt = bytesToStr(bytes);
                if (/^\s*[\{\[]/.test(txt)) {
                    /* 必须能真解析成 JSON，否则是多剥了一层导致的错位，继续解下一层 */
                    try { JSON.parse(txt); return { kind: 'plain', text: txt, layers: layers }; } catch (e) {}
                }
            }
        }
        let unq;
        try { unq = decodeURIComponent(v); } catch (e) { break; }
        if (unq === v) break;          // 已经无可解
        v = unq;
        layers++;
    }
    return null;
}

/* 从 payload 里删除目标事件，返回 {text, removed} */
function scrubPayload(text) {
    let obj;
    try { obj = JSON.parse(text); } catch (e) { return { removed: 0, text: text }; }

    let removed = 0;
    const drop = CFG.dropEventIds;

    /* 常见结构: {data:[{pr:{event_id:'app_risk_result'}, ...}, ...]} */
    if (Array.isArray(obj.data)) {
        const before = obj.data.length;
        obj.data = obj.data.filter(function (it) {
            const id = it && it.pr && (it.pr.event_id || it.pr.eventId);
            if (id && drop.indexOf(id) >= 0) { removed++; return false; }
            return true;
        });
        if (removed) log('删除 data 条目 ' + removed + '/' + before);
    }

    /* 兜底: 顶层是数组 */
    if (Array.isArray(obj)) {
        const before = obj.length;
        const kept = obj.filter(function (it) {
            const id = it && it.pr && (it.pr.event_id || it.pr.eventId);
            if (id && drop.indexOf(id) >= 0) { removed++; return false; }
            return true;
        });
        if (removed) {
            obj.length = 0;
            kept.forEach(function (x) { obj.push(x); });
            log('删除顶层条目 ' + removed + '/' + before);
        }
    }

    return { removed: removed, text: JSON.stringify(obj) };
}

/* ------------------------------ 主流程 ----------------------------------- */

(function main() {
    const url = ($request && $request.url) || '';
    const body = ($request && $request.body) || '';

    if (!/touch\.ccb\.com/.test(url)) return $done({});
    if (!body) return $done({});

    const raw = extractD(body);
    if (!raw) {
        log('无 d 参数，放行: ' + url);
        return $done({});
    }

    const dec = decodeD(raw);
    if (!dec) {
        log('d 无法解析（可能是 gzip 但当前 Loon 没有 $utils.ungzip），fallback=' + CFG.fallback);
        if (CFG.fallback === 'drop') { notify('整条丢弃（无法解压）'); return fakeOk(); }
        return $done({});
    }

    const res = scrubPayload(dec.text);
    if (res.removed === 0) {
        log('未含 ' + CFG.dropEventIds.join(',') + '，放行');
        return $done({});
    }

    /* 重新编码回 d=，保持原有层数 */
    let newVal;
    if (dec.kind === 'gzip') {
        const gz = gzip(res.text);
        if (!gz) {
            log('gzip 重新压缩失败，按 fallback=' + CFG.fallback);
            return CFG.fallback === 'drop' ? fakeOk() : $done({});
        }
        newVal = bytesToB64(gz);
    } else {
        newVal = bytesToB64(strToBytes(res.text));
    }
    /* 按原编码层数重建；0 层时至少编码一次，避免 '+' 在表单体里被当成空格 */
    const times = dec.layers > 0 ? dec.layers : 1;
    for (let i = 0; i < times; i++) newVal = encodeURIComponent(newVal);

    const newBody = body.replace(/(^|&)d=[^&]*/, '$1d=' + newVal);
    log('已剔除 ' + res.removed + ' 条风控埋点，长度 ' + body.length + ' -> ' + newBody.length);
    notify('剔除 ' + res.removed + ' 条 app_risk_result');
    $done({ body: newBody });
})();
