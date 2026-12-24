// Sites where only the owner publishes, so a page there is as trustworthy as the
// product it documents. A host that carries what its users write (GitHub, gists,
// Notion, npm pages, storage buckets, *.github.io), a forum, a questions section
// or a playground must never be added: an attacker would simply publish there.
const VENDOR_DOCS = new Set([
  "developers.cloudflare.com", "docs.cloud.google.com", "ai.google.dev", "docs.aws.amazon.com", "docs.github.com", "code.claude.com", "docs.anthropic.com",
  "docs.python.org", "nodejs.org", "docs.npmjs.com", "react.dev", "nextjs.org", "docs.expo.dev", "docs.stripe.com", "www.remotion.dev",
]);
// Content networks that serve packages straight from npm. The path decides:
// jsdelivr also serves any GitHub repository under /gh/.
// esm.sh is left out: it builds from GitHub and pull requests under many paths.
const NPM_CDNS: Record<string, string> = { "cdn.jsdelivr.net": "/npm/", "unpkg.com": "/" };

// Only characters every reader agrees on. Node and Python find different hosts
// in "https://react.dev\\@other.example/", and a comma can join two addresses.
const PLAIN = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~/@^";
function parse(address: string): URL | undefined {
  if (!address.startsWith("https://") || address.indexOf("://", 8) >= 0) return undefined;
  const end = [...address].findIndex((char) => char === "?" || char === "#");
  for (const char of (end < 0 ? address : address.slice(0, end)).slice(8)) if (!PLAIN.includes(char)) return undefined;
  try {
    const url = new URL(address);
    // A name before the @ makes a link look like another site.
    return url.protocol === "https:" && !url.username && !url.password && !url.port ? url : undefined;
  } catch { return undefined; }
}
export const isVendorDocs = (address: string): boolean => VENDOR_DOCS.has(parse(address)?.hostname ?? "");

/** An npm package loaded from a CDN, or Deno's pinned standard library: what `npx` or `npm install` would fetch. */
export function isNpmCdn(address: string): boolean {
  const url = parse(address);
  if (!url) return false;
  if (url.hostname === "deno.land" && url.pathname.startsWith("/std@") && !url.pathname.includes("..")) {
    const version = url.pathname.slice(5, url.pathname.indexOf("/", 5) < 0 ? undefined : url.pathname.indexOf("/", 5));
    return version.length > 0 && version[0] >= "0" && version[0] <= "9";
  }
  const prefix = Object.hasOwn(NPM_CDNS, url.hostname) ? NPM_CDNS[url.hostname] : undefined;
  if (prefix === undefined || !url.pathname.startsWith(prefix)) return false;
  const first = url.pathname.slice(prefix.length).split("/")[0];
  return !!first && !first.startsWith("~");
}
