/**
 * 额外的 XSS 防护响应头。
 *
 * 由 next.config.ts 的 headers() 挂到所有路径上，Next.js 在生成响应时写入。
 * Netlify 上的 Next runtime、Docker 和 `next start` 都会带上这些头。
 * 线上已有的 Strict-Transport-Security 由 Cloudflare 下发，这里不重复设置，
 * 也不处理 apex 域名的 HTTPS。
 *
 * 使用 Content-Security-Policy-Report-Only：浏览器只记录违规，不拦截。
 * 策略按站点真实会加载的资源来写，避免以后改成强制执行时误伤播放和页面。
 */

/** 仅报告、不拦截。不要同时下发强制执行的 Content-Security-Policy。 */
export const CSP_REPORT_ONLY_HEADER_NAME = 'Content-Security-Policy-Report-Only';

/**
 * 各指令对应的实际加载方式：
 * - script-src：脚本都在同源 `/_next/static`。根布局有一段同步主题的内联脚本，
 *   Next.js App Router 还会注入随请求变化的 RSC 内联脚本（`self.__next_f`）。
 *   这些脚本无法用固定哈希覆盖，nonce 又会让目前被边缘缓存的首页 HTML 失效，
 *   所以保留 'unsafe-inline'。不放行任意外链脚本，也不加 'unsafe-eval'
 *   （生产构建的 Next / hls.js / Artplayer / mpegts.js 都不依赖 eval）。
 * - style-src：样式表在同源；Artplayer 会写元素的 style，需要 'unsafe-inline'。
 *   字体是系统字体栈，没有第三方样式或字体 CDN。
 * - img-src：封面除了同源 `/api/proxy`，还会直连豆瓣、镜像和用户源站的任意
 *   http(s) 图床；hls.js 的内嵌封面和本地下载会用到 data: / blob:。
 * - media-src：点播和直播先直连片源，失败才回退到同源代理。hls.js / mpegts.js
 *   通过 MediaSource 把画面交给 blob:，字幕也会转成 blob:。
 * - connect-src：页面请求同源 `/api/*`，页脚会请求 api.github.com；
 *   hls.js 与预取器在直连播放时还会 fetch 任意片源主机。主机名在构建期无法枚举。
 * - worker-src：点播和直播的 hls.js 都开了 enableWorker，Worker 脚本来自 blob:。
 * - object-src / frame-src / base-uri / form-action：页面不使用插件、iframe
 *   或跨站表单，收紧这些入口不会影响播放。frame-ancestors 在 Report-Only
 *   下会被浏览器忽略，写在这里是为了以后改成强制执行时策略不用再改。
 * 不使用 upgrade-insecure-requests：不少采集站和直播源是 http，升级会打断播放。
 */
export const CONTENT_SECURITY_POLICY_REPORT_ONLY = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-src 'none'",
  "frame-ancestors 'self'",
  "form-action 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob: https: http:",
  "media-src 'self' blob: data: https: http:",
  "font-src 'self' data:",
  "connect-src 'self' https: http:",
  "worker-src 'self' blob:",
  "manifest-src 'self'",
].join('; ');

export const SECURITY_HEADERS: { key: string; value: string }[] = [
  {
    key: CSP_REPORT_ONLY_HEADER_NAME,
    value: CONTENT_SECURITY_POLICY_REPORT_ONLY,
  },
  // 线上响应已有此头（边缘层）。应用层显式再写一次，避免只存在于托管配置里、
  // 换运行环境后丢失。与现有值相同，重复下发不会改变行为。
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
  { key: 'Referrer-Policy', value: 'no-referrer' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
  { key: 'X-Robots-Tag', value: 'noindex, nofollow' },
];
