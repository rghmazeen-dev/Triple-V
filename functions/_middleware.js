// Cloudflare Pages middleware: only the public site files are served.
// Everything else in the repository (TODO.md, plan.md, supabase/,
// SECURITY_FIX_RUNBOOK.md, manus-routes.json, ...) returns 404, while the
// pages and assets the site needs — including the Shuu bouquet video at
// assets/bouquet_bloom.mp4.b64 and assets/tulip_bouquet.mp4 — keep working.
const ALLOWED_PATHS = new Set([
  '/',
  '/index',
  '/index.html',
  '/chat-app',
  '/chat-app.html',
  '/secret-hub-active_or_decline',
  '/secret-hub-active_or_decline.html',
  '/favicon.ico',
]);

export async function onRequest(context) {
  const url = new URL(context.request.url);
  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname);
  } catch (_) {
    return new Response('Not found', { status: 404 });
  }
  const lower = pathname.toLowerCase();
  if (lower.includes('..') || lower.includes('\\')) {
    return new Response('Not found', { status: 404 });
  }
  if (ALLOWED_PATHS.has(lower) || lower.startsWith('/assets/')) {
    return context.next();
  }
  return new Response('Not found', {
    status: 404,
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
  });
}
