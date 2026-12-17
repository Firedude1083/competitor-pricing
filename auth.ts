// Password gate: HTTP Basic auth. The password is read from the SITE_PASSWORD
// environment variable in Netlify (Site configuration -> Environment variables).
// If that variable is not set, every request is refused.
import type { Context } from "@netlify/edge-functions";

function safeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const x = enc.encode(a);
  const y = enc.encode(b);
  let diff = x.length ^ y.length;
  const len = Math.max(x.length, y.length);
  for (let i = 0; i < len; i++) {
    diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  }
  return diff === 0;
}

export default async (request: Request, context: Context) => {
  const expected = Deno.env.get("SITE_PASSWORD");
  const challenge = { "WWW-Authenticate": 'Basic realm="Competitor Pricing", charset="UTF-8"' };

  if (!expected) {
    return new Response("Site is locked: SITE_PASSWORD is not configured.", { status: 503 });
  }

  const header = request.headers.get("authorization") ?? "";
  if (header.startsWith("Basic ")) {
    try {
      const decoded = atob(header.slice(6));
      const idx = decoded.indexOf(":");
      const pass = idx >= 0 ? decoded.slice(idx + 1) : "";
      if (safeEqual(pass, expected)) {
        return context.next();
      }
    } catch {
      // malformed header: fall through to challenge
    }
  }

  return new Response("Password required.", { status: 401, headers: challenge });
};
