import { isIP } from "node:net";
import { domainToASCII, domainToUnicode } from "node:url";

// Matching view only: every Unicode default ignorable code point (covers TAG characters, fillers, bidi controls).
export const HIDDEN_UNICODE = /[\p{Default_Ignorable_Code_Point}\u2800]/gu;

// shortcut: compact common Latin lookalikes only, use the full UTS 39 table for broader identifier coverage.
const CONFUSABLES: Record<string, string> = {
  а: "a", е: "e", о: "o", р: "p", с: "c", х: "x", у: "y", і: "i", ј: "j", к: "k", м: "m", т: "t", в: "b", н: "h", ѕ: "s",
  α: "a", ο: "o", ρ: "p", χ: "x", ν: "v", κ: "k", τ: "t", ι: "i", ε: "e", υ: "u", ϲ: "c"
};

export function identifierSkeleton(input: string): string {
  return [...input.normalize("NFKC").replace(HIDDEN_UNICODE, "").toLowerCase()]
    .map((char) => CONFUSABLES[char] ?? char).join("");
}

function canonicalMappedIpv4(host: string): string {
  const mapped = /^\[::ffff:([\da-f]{1,4}):([\da-f]{1,4})\]$/u.exec(host);
  if (!mapped) return host;
  const hi = Number.parseInt(mapped[1]!, 16);
  const lo = Number.parseInt(mapped[2]!, 16);
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

export function canonicalHost(input: string): string {
  const cleaned = input.normalize("NFKC").replace(HIDDEN_UNICODE, "").trim().replace(/\.$/u, "").toLowerCase();
  const host = isIP(cleaned) === 6 ? `[${cleaned}]` : cleaned;
  // Let the WHATWG URL parser canonicalize host spellings (IPv4 forms, percent-encoding, IDNA) so
  // every caller compares the same form a client would actually connect to.
  try {
    const parsed = new URL(`http://${host}/`).hostname.replace(/\.$/u, "");
    if (parsed) return canonicalMappedIpv4(parsed);
  } catch {
    // Not a valid URL host; fall back to IDNA only.
  }
  return domainToASCII(host) || host;
}

/** Lowercases and strips invisible characters from the local part, canonicalizes the domain. */
export function canonicalEmail(input: string): string {
  const text = input.normalize("NFKC").replace(HIDDEN_UNICODE, "").trim().toLowerCase();
  const at = text.lastIndexOf("@");
  if (at <= 0 || at === text.length - 1) return text;
  return `${text.slice(0, at)}@${canonicalHost(text.slice(at + 1))}`;
}

export function hostSkeleton(input: string): string {
  return identifierSkeleton(domainToUnicode(canonicalHost(input)) || input);
}

// Plain 2- or 3-part decimal tokens (amounts like 98.70 or 50.0, version numbers like 1.2.3)
// are omitted from tokenViews() so domainToUnicode() does not expand them into general-text
// IPv4 tokens ("98.0.0.70"). They are still extracted into destinationTokens by
// extractDestinationObservables() for non-destinationOnly untrusted sources so destination-role
// fields (URLs, hostnames) still match shorthand IPv4 addresses such as "45.7" or "203.28933".
// Leading-zero first parts ("0177.1"), hex ("0x7f.1"), 4-part dotted IPv4 ("1.2.3.4"), and
// explicit URLs ("http://127.1/") still expand in tokenViews().
const PLAIN_DECIMAL_NUMBER_RE = /^(?:0|[1-9]\d*)(?:\.\d+){1,2}$/u;

export function tokenViews(token: string): string[] {
  try {
    const url = new URL(token);
    const host = canonicalHost(url.hostname);
    url.hostname = hostSkeleton(host);
    return [token, host, hostSkeleton(host), url.toString()];
  } catch {
    const cleaned = token.normalize("NFKC").replace(HIDDEN_UNICODE, "");
    const decoded = PLAIN_DECIMAL_NUMBER_RE.test(cleaned) ? token : (domainToUnicode(token) || token);
    return [token, identifierSkeleton(decoded)];
  }
}
