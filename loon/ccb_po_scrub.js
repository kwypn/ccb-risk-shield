/* ============================================================================
 * ccb_po_scrub.js —— 建行埋点（touch.ccb.com/po）风控上报裁剪
 * ----------------------------------------------------------------------------
 * 请求体：  d = URLEncode x1~x3 ( base64( gzip( JSON ) ) )
 * 实际结构：{"dt":"evt","data":[{pr:{...}}, ...]}，pr 里是全部上报字段
 *           （event_id / PAGE_TITLE / EVENT_NAME / ELEMENT_CONTENT / IP / carrier ...）
 *
 * 三件事：
 *   ① 删条目  event_id 命中黑名单，或 PAGE_TITLE/EVENT_NAME/ELEMENT_CONTENT 含风险弹窗关键词
 *              —— 风险弹窗埋点等于 App 在向服务端自报"我拦过你了"
 *   ② 修环境  IP 是 fe80::/fc../fd.. 本地链路或 ULA 地址 → 改成 192.168.x.x
 *              carrier=未知 且 network_type=WIFI → 改成中国移动
 *              WIFI 下 wifi 字段为空 → 补一个 SSID
 *   ③ 原样回写 保持「两层 URL 编码」，否则服务端 base64 解错（gzip invalid block）
 *
 * 运行时：Loon http-request 脚本（requires-body = true）  引擎：JavaScriptCore
 * ==========================================================================*/

const CFG = {
    dropEventIds: [
        'app_risk_result',
        'app_risk_scene',
        'app_security_check',
        'risk_detect',
        'env_check_result'
    ],
    /* ★ 宁多勿漏：「风险」两个字就够做触发词。
       /po 是纯埋点通道，少几条不影响业务；漏一条就等于把「我弹过你」发给服务端。 */
    dropKeywords: ['风险', '环境异常', 'S004', 'vpnProxy', '检测弹窗', '安全提示'],
    fakeIp: '192.168.1.108',
    fakeCarrier: '中国移动',
    fakeSsid: 'CMCC-Home',
    maxLayers: 6,
    maxLen: 3 * 1024 * 1024,
    fallback: 'drop',        // $utils.ungzip 缺失时：'drop' 整条丢弃 / 'pass' 原样放行
    verbose: true
};

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/* ------------------------------------------------------------------ 工具 */

function log(m) {
    if (!CFG.verbose) return;
    try { console.log('[CCB-RISK] ' + m); } catch (e) {}
}

function b64ToBytes(s) {
    s = String(s).replace(/[^A-Za-z0-9+/=]/g, '');
    const out = [];
    let buf = 0, bits = 0;
    for (let i = 0; i < s.length; i++) {
        const v = B64.indexOf(s[i]);
        if (v < 0) continue;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 0xff); }
    }
    return new Uint8Array(out);
}

function bytesToB64(u8) {
    let out = '';
    for (let i = 0; i < u8.length; i += 3) {
        /* ★ &0xFF：$utils.gzip 返回带符号 Int8Array，负值索引 B64 得 undefined，
           拼出 "undefined" 会污染 base64（gzip 魔数变成 1f ef bf bd） */
        const b0 = u8[i] & 0xFF;
        const b1 = u8[i + 1] === undefined ? undefined : (u8[i + 1] & 0xFF);
        const b2 = u8[i + 2] === undefined ? undefined : (u8[i + 2] & 0xFF);
        out += B64[b0 >> 2];
        out += B64[((b0 & 3) << 4) | ((b1 === undefined ? 0 : b1) >> 4)];
        out += b1 === undefined ? '=' : B64[((b1 & 15) << 2) | ((b2 === undefined ? 0 : b2) >> 6)];
        out += b2 === undefined ? '=' : B64[b2 & 63];
    }
    return out;
}

function isGzip(u8) { return u8.length > 2 && u8[0] === 0x1f && u8[1] === 0x8b; }

function bytesToStr(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    try { return decodeURIComponent(escape(s)); } catch (e) { return s; }
}

function strToBytes(str) {
    const enc = unescape(encodeURIComponent(str));
    const u8 = new Uint8Array(enc.length);
    for (let i = 0; i < enc.length; i++) u8[i] = enc.charCodeAt(i) & 0xFF;
    return u8;
}

function ungzip(u8) {
    if (typeof $utils === 'undefined' || !$utils) return null;
    const fn = $utils.ungzip || $utils.gunzip;
    if (typeof fn !== 'function') return null;
    try {
        const r = fn(u8);
        if (!r) return null;
        return typeof r === 'string' ? r : bytesToStr(new Uint8Array(r));
    } catch (e) { return null; }
}

function gzipStr(str) {
    if (typeof $utils === 'undefined' || !$utils || typeof $utils.gzip !== 'function') return null;
    try { return $utils.gzip(str); } catch (e) { return null; }
}

/* --------------------------------------------------------------- 拆 payload */

/** 逐层剥 URLDecode → base64 → gzip/JSON，返回 {kind,text,layers} 或 null */
function decryptPayload(raw) {
    let v = String(raw);
    let layers = 0;
    while (v && layers < CFG.maxLayers) {
        const t = v.replace(/\s+/g, '');
        if (t.length > 16 && /^[A-Za-z0-9+/=]+$/.test(t)) {
            const bytes = b64ToBytes(t);
            if (bytes.length > 2) {
                if (isGzip(bytes)) {
                    const txt = ungzip(bytes);
                    if (txt) return { kind: 'gzip', text: txt, layers: layers };
                    log('gzip 无法解压（$utils.ungzip 缺失）');
                    return null;
                }
                const txt = bytesToStr(bytes);
                if (/^\s*[\{\[]/.test(txt)) {
                    /* 必须真能解析成 JSON，否则是多剥了一层导致的错位，继续解下一层 */
                    try { JSON.parse(txt); return { kind: 'plain', text: txt, layers: layers }; }
                    catch (e) {}
                }
            }
        }
        let unq;
        try { unq = decodeURIComponent(v); } catch (e) { break; }
        if (unq === v) break;
        v = unq;
        layers++;
    }
    return null;
}

/* ----------------------------------------------------------------- 环境修补 */

function fixEnv(pr) {
    let changed = false;

    const ip = pr['IP'];
    if (typeof ip === 'string' && ip.indexOf(':') >= 0) {
        /* fe80/ fec0 = 本地链路，fc00/fd00 = ULA，都是虚拟网卡的产物 */
        if (/^fe[89ab]/i.test(ip) || /^fc/i.test(ip) || /^fd/i.test(ip)) {
            pr['IP'] = CFG.fakeIp;
            changed = true;
        }
    }

    if (String(pr['carrier'] || '') === '未知' &&
        /^WIFI$/i.test(String(pr['network_type'] || ''))) {
        pr['carrier'] = CFG.fakeCarrier;
        changed = true;
    }

    /* WIFI 但 SSID 空 —— 隧道接管后网络栈丢掉的字段 */
    if (/^WIFI$/i.test(String(pr['network_type'] || '')) &&
        (pr['wifi'] === '' || pr['wifi'] === undefined)) {
        pr['wifi'] = CFG.fakeSsid;
        changed = true;
    }

    return changed;
}

/* ★ 全字段扫描，不要只盯那几个字段名。
 *   实测风险信息会藏在 SHARE_URL_PATH / PAGE_LOST_REASON / EV_RTE_DSC 这类位置，
 *   例如 PAGE_TITLE 是「我的频道首页」，但 SHARE_URL_PATH 写着
 *   「风险检测弹窗_风险场景_S004_继续使用_按钮点击」—— 只查三四个字段就会漏。 */
function isRiskPopup(pr) {
    let blob = '';
    for (const k in pr) {
        const v = pr[k];
        if (typeof v === 'string') blob += v + '\u0001';
    }
    if (!blob) return false;
    for (let i = 0; i < CFG.dropKeywords.length; i++) {
        if (blob.indexOf(CFG.dropKeywords[i]) >= 0) return true;
    }
    return false;
}

/* ------------------------------------------------------------------ 主流程 */

function scrubPayload(text) {
    let obj;
    try { obj = JSON.parse(text); } catch (e) { return { removed: 0, patched: 0, text: text }; }

    let removed = 0, patched = 0;

    let arr = null;
    if (obj && Array.isArray(obj.data)) arr = obj.data;
    else if (Array.isArray(obj)) arr = obj;

    if (arr) {
        const keep = [];
        for (let i = 0; i < arr.length; i++) {
            const it = arr[i];
            if (!it || typeof it !== 'object') { keep.push(it); continue; }
            const pr = it.pr || it.PR || it;
            const eid = String(pr['event_id'] || pr['EVENT_ID'] || '');

            let drop = false;
            for (let k = 0; k < CFG.dropEventIds.length; k++) {
                if (eid === CFG.dropEventIds[k]) { drop = true; break; }
            }
            if (!drop && isRiskPopup(pr)) drop = true;
            if (drop) { removed++; continue; }

            if (fixEnv(pr)) patched++;
            keep.push(it);
        }
        if (removed) {
            if (obj && Array.isArray(obj.data)) obj.data = keep;
            else obj = keep;
        }
    }

    return { removed: removed, patched: patched, text: JSON.stringify(obj) };
}

(function main() {
    const bodyRaw = ($request && $request.body) || '';
    if (!bodyRaw) { log('空 body'); return $done({}); }

    /* Loon 对 x-www-form-urlencoded 有时给原文，有时给 base64 文本 —— 两种都试 */
    let body = bodyRaw;
    if (body.indexOf('d=') < 0) {
        const dec = bytesToStr(b64ToBytes(bodyRaw));
        if (dec.indexOf('d=') >= 0) body = dec;
    }
    if (body.length > CFG.maxLen) { log('body 过大，放行'); return $done({}); }

    const dAt = body.indexOf('d=');
    if (dAt < 0) { log('无 d 参数，放行'); return $done({}); }

    let val = body.slice(dAt + 2);
    const amp = val.indexOf('&');
    let tail = '';
    if (amp >= 0) { tail = val.slice(amp); val = val.slice(0, amp); }

    const mid = decryptPayload(val);
    if (!mid) {
        log('d 无法解析，fallback=' + CFG.fallback);
        if (CFG.fallback === 'drop') {
            return $done({
                response: {
                    status: 200,
                    headers: { 'Content-Type': 'application/json;charset=UTF-8' },
                    body: '{"code":"0","msg":"ok"}'
                }
            });
        }
        return $done({});
    }

    const out = scrubPayload(mid.text);
    if (!out.removed && !out.patched) {
        log('无命中（layers=' + mid.layers + '）');
        return $done({});
    }

    let b64;
    if (mid.kind === 'gzip') {
        const gz = gzipStr(out.text);
        if (!gz) { log('无 $utils.gzip，无法回写，放行'); return $done({}); }
        b64 = bytesToB64(gz);
    } else {
        b64 = bytesToB64(strToBytes(out.text));
    }

    /* ★ 建行是两层 URL 编码（HAR 里看到 %252B），必须补回两层 */
    const newVal = encodeURIComponent(encodeURIComponent(b64));

    /* ★ 不用 replace：替换串里的 $ 有特殊语义（$$ / $& / $' / $`） */
    const newBody = body.slice(0, dAt) + 'd=' + newVal + tail;

    log('剔除 ' + out.removed + ' 条 / 修补 ' + out.patched + ' 条，length ' +
        body.length + ' -> ' + newBody.length);

    $done({ body: newBody });
})();
