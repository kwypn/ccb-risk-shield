/* ============================================================================
 * ccb_ftss_fake.js  —— dvfp / ftss 风控上报「伪成功」，同时给 pinning 留后路
 * ----------------------------------------------------------------------------
 * 为什么要脚本而不是 [Rule] REJECT：
 *   2026-12-01 抓包显示 dvfp.ftss.ccb.com 命中的是配置里更靠前的
 *   `DOMAIN-SUFFIX,dvfp.ftss.ccb.com,DIRECT`，插件里的 REJECT 被它盖掉了
 *   （HAR 的 _loon.rule 字段能直接看到终判结果）。脚本不参与路由匹配，
 *   只要 MITM 覆盖到就一定执行。
 *
 * 按 TXCODE 分流：
 *   PushAppThreatLevelInfo_*   →  伪 000000（威胁等级不落库）
 *   GetAppConf / GetFewAppConf  →  原样放行（SDK 靠它拿配置，拦了会异常）
 *   其它                         →  原样放行
 *
 * 运行时：Loon http-request 脚本（requires-body = true）  引擎：JavaScriptCore
 * ==========================================================================*/

const CFG = {
    fakeTxcodes: /^PushAppThreatLevelInfo/i,
    logTag: '[CCB-FTSS]',
    verbose: true
};

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function b64ToStr(s) {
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
    let str = '';
    for (let i = 0; i < out.length; i++) str += String.fromCharCode(out[i]);
    try { return decodeURIComponent(escape(str)); } catch (e) { return str; }
}

function log(m) {
    if (!CFG.verbose) return;
    try { console.log(CFG.logTag + ' ' + m); } catch (e) {}
}

(function main() {
    const body = ($request && $request.body) || '';
    if (!body) { log('空 body'); return $done({}); }

    /* 请求体是 x-www-form-urlencoded；Loon 可能给原文，也可能给 base64 文本 */
    let form = body;
    if (!/TXCODE=/i.test(form)) {
        const dec = b64ToStr(body);
        if (/TXCODE=/i.test(dec)) form = dec;
    }

    const m = /TXCODE=([^&]+)/i.exec(form);
    const txcode = m ? decodeURIComponent(m[1]) : '';
    if (!txcode) { log('无 TXCODE，放行'); return $done({}); }

    if (!CFG.fakeTxcodes.test(txcode)) { log('放行 ' + txcode); return $done({}); }

    log('拦截 ' + txcode + ' → 伪 000000');
    $done({
        response: {
            status: 200,
            headers: { 'Content-Type': 'application/json;charset=UTF-8' },
            body: JSON.stringify({
                Ret_Enc_Inf: '',
                Res_Rtn_Code: '000000',
                Res_Rtn_Msg: '',
                SYS_EVT_TRACE_ID: '101038UNK' + Date.now()
            })
        }
    });
})();
