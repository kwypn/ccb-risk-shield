/* ============================================================================
 * ccb_ftss_fake.js —— dvfp / ftss 风控上报「伪成功」响应（备选方案）
 * ----------------------------------------------------------------------------
 * 用途:  当 CCBRiskShield.plugin 里 [Rule] 的 REJECT 让 app 出现网络异常提示时，
 *        改为 MITM 拦下请求并直接返回 200，让 SDK 认为上报成功、不再重试。
 *
 * 与 REJECT 的区别:
 *   REJECT    —— 连接直接断，最彻底，但极少数 SDK 会把「上报失败」也当风险信号
 *   本脚本    —— 服务端收不到数据，但客户端认为成功，行为最平滑
 *
 * 两者服务端效果相同（数据都到不了建行），按 app 表现二选一。
 * ==========================================================================*/

(function () {
    const url = ($request && $request.url) || '';
    try { console.log('[CCB-RISK] 拦截风控上报: ' + url); } catch (e) {}

    $done({
        response: {
            status: 200,
            headers: {
                'Content-Type': 'application/json;charset=UTF-8',
                'Cache-Control': 'no-store'
            },
            body: '{"code":"000000","message":"success","data":null}'
        }
    });
})();
