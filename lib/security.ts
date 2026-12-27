import { promises as dns } from 'dns';
import http from 'http';
import https from 'https';
import net from 'net';
import { NextResponse } from 'next/server';

export const REQUEST_TIMEOUT_MS = 8000;
export const MAX_IMAGE_BYTES = 15 * 1024 * 1024; // 15 MB
export const MAX_HTML_BYTES = 2 * 1024 * 1024; // 2 MB
export const MAX_REDIRECTS = 3;
export const MAX_URL_LENGTH = 2048;
export const MAX_IMAGE_DIMENSION = 4096;
export const MIN_IMAGE_QUALITY = 1;
export const MAX_IMAGE_QUALITY = 100;

const SAFE_IMAGE_MIME_MAP: Record<string, string> = {
  'image/jpeg': 'image/jpeg',
  'image/jpg': 'image/jpeg',
  'image/png': 'image/png',
  'image/webp': 'image/webp',
  'image/gif': 'image/gif',
  'image/avif': 'image/avif',
  'image/bmp': 'image/bmp',
  'image/x-icon': 'image/x-icon',
  'image/vnd.microsoft.icon': 'image/vnd.microsoft.icon',
};

const BLOCKED_EXACT_HOSTNAMES: Record<string, boolean> = {
  localhost: true,
  'localhost.localdomain': true,
  'metadata.google.internal': true,
  'metadata.goog': true,
  metadata: true,
  'instance-data': true,
  'kubernetes.default': true,
  'kubernetes.default.svc': true,
};

const BLOCKED_SUFFIX_HOSTNAMES = [
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.home.arpa',
];

export const PROXY_ALLOWED_HOSTS: Record<string, boolean> = {
  // Gravatar (default @gati/auth avatars)
  'gravatar.com': true,
  'www.gravatar.com': true,
  'secure.gravatar.com': true,
  '0.gravatar.com': true,
  '1.gravatar.com': true,
  '2.gravatar.com': true,
  // Google OAuth profile photos (explicitly lh1..lh6 to avoid user-hosted *.googleusercontent.com)
  'lh1.googleusercontent.com': true,
  'lh2.googleusercontent.com': true,
  'lh3.googleusercontent.com': true,
  'lh4.googleusercontent.com': true,
  'lh5.googleusercontent.com': true,
  'lh6.googleusercontent.com': true,
  // Own static image origins (i.ezegatica.com excluded to prevent self-proxy loops)
  'gatica.sirv.com': true,
  'cdn.ezegatica.com': true,
  'ezegatica.com': true,
};

function isSelfOrPreviewHost(hostname: string): boolean {
  return (
    hostname === 'i.ezegatica.com' ||
    hostname === 'vercel.app' ||
    hostname.endsWith('.vercel.app')
  );
}

export function isAllowedProxyHost(rawHostname: string): boolean {
  const hostname = normalizeHostname(rawHostname);
  if (!hostname || net.isIP(hostname) !== 0) {
    return false;
  }
  if (isBlockedHostname(hostname) || isSelfOrPreviewHost(hostname)) {
    return false;
  }
  if (PROXY_ALLOWED_HOSTS[hostname]) {
    return true;
  }

  const extraRaw = process.env.PROXY_EXTRA_ALLOWED_HOSTS;
  if (extraRaw) {
    const entries = extraRaw.split(',');
    for (let i = 0; i < entries.length; i++) {
      const candidate = normalizeHostname(entries[i]);
      if (
        !candidate ||
        candidate.indexOf('*') !== -1 ||
        net.isIP(candidate) !== 0 ||
        isBlockedHostname(candidate) ||
        isSelfOrPreviewHost(candidate)
      ) {
        continue;
      }
      if (hostname === candidate) {
        return true;
      }
    }
  }

  return false;
}

const REDIRECT_STATUS_CODES: Record<number, boolean> = {
  301: true,
  302: true,
  303: true,
  307: true,
  308: true,
};

const ALLOWED_SIRV_FORMATS: Record<string, boolean> = {
  optimal: true,
  webp: true,
  jpg: true,
  jpeg: true,
  png: true,
  avif: true,
  gif: true,
};

const ALLOWED_SIRV_SCALE_OPTIONS: Record<string, boolean> = {
  fit: true,
  fill: true,
  noup: true,
  ignore: true,
};

export const IMAGE_SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': "default-src 'none'; sandbox",
};

export class ProxyError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function errorResponse(status: number, message: string): NextResponse {
  return new NextResponse(message, {
    status,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function normalizeHostname(hostname: string): string {
  let host = hostname.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  while (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  return host;
}

function extractRawAuthorityHost(rawUrl: string): string | null {
  const match = rawUrl.match(/^https?:\/\/([^/?#]+)/i);
  if (!match) {
    return null;
  }
  let authority = match[1];
  const atIndex = authority.lastIndexOf('@');
  if (atIndex !== -1) {
    authority = authority.slice(atIndex + 1);
  }
  if (authority.startsWith('[')) {
    const closeBracket = authority.indexOf(']');
    if (closeBracket === -1) {
      return null;
    }
    return authority.slice(1, closeBracket);
  }
  const colonIndex = authority.indexOf(':');
  if (colonIndex !== -1) {
    authority = authority.slice(0, colonIndex);
  }
  return authority;
}

function hasNonCanonicalIpEncoding(rawHost: string): boolean {
  const host = normalizeHostname(rawHost);
  if (!host) {
    return true;
  }
  // Reject integer-only (e.g. 2130706433) and hex-only (e.g. 0x7f000001) hosts
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    return true;
  }
  const labels = host.split('.');
  let allNumericLike = true;
  for (let i = 0; i < labels.length; i++) {
    const label = labels[i];
    if (!/^(0x[0-9a-f]+|\d+)$/i.test(label)) {
      allNumericLike = false;
      break;
    }
  }
  if (allNumericLike) {
    // Reject shorthand IPv4 (e.g. 127.1), hex labels (e.g. 0x7f.0.0.1), or octal labels (e.g. 0177.0.0.1)
    if (labels.length !== 4) {
      return true;
    }
    for (let i = 0; i < labels.length; i++) {
      const label = labels[i];
      if (/^0x/i.test(label) || /^0\d+$/.test(label)) {
        return true;
      }
    }
  }
  return false;
}

function parseIPv4(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    return null;
  }
  const octets: number[] = [];
  for (let i = 0; i < 4; i++) {
    const part = parts[i];
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) {
      return null;
    }
    const value = Number(part);
    if (value < 0 || value > 255) {
      return null;
    }
    octets.push(value);
  }
  return octets;
}

export function isBlockedIPv4(ip: string): boolean {
  const octets = parseIPv4(ip);
  if (!octets) {
    return true;
  }
  const a = octets[0];
  const b = octets[1];
  const c = octets[2];

  if (a === 0) return true; // 0.0.0.0/8 (current network)
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local & cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF protocol)
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved/broadcast)
  return false;
}

function parseIPv6Groups(ip: string): number[] | null {
  const lower = ip.toLowerCase();
  if (lower.indexOf('%') !== -1) {
    return null;
  }

  let working = lower;
  const lastColon = working.lastIndexOf(':');
  if (working.indexOf('.') !== -1) {
    if (lastColon === -1) {
      return null;
    }
    const ipv4Part = working.slice(lastColon + 1);
    const octets = parseIPv4(ipv4Part);
    if (!octets) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = working.slice(0, lastColon + 1) + hi + ':' + lo;
  }

  const halves = working.split('::');
  if (halves.length > 2) {
    return null;
  }

  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];

  const totalExplicit = left.length + right.length;
  if (halves.length === 1 && totalExplicit !== 8) {
    return null;
  }
  if (halves.length === 2 && totalExplicit >= 8) {
    return null;
  }

  const missing = 8 - totalExplicit;
  const rawGroups: string[] = [];
  for (let i = 0; i < left.length; i++) rawGroups.push(left[i]);
  for (let i = 0; i < missing; i++) rawGroups.push('0');
  for (let i = 0; i < right.length; i++) rawGroups.push(right[i]);

  if (rawGroups.length !== 8) {
    return null;
  }

  const groups: number[] = [];
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(rawGroups[i])) {
      return null;
    }
    groups.push(parseInt(rawGroups[i], 16));
  }
  return groups;
}

export function isBlockedIPv6(ip: string): boolean {
  const g = parseIPv6Groups(ip);
  if (!g) {
    return true;
  }

  // ::/128 (unspecified)
  if (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0 &&
    g[6] === 0 &&
    g[7] === 0
  ) {
    return true;
  }
  // ::1/128 (loopback)
  if (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0 &&
    g[6] === 0 &&
    g[7] === 1
  ) {
    return true;
  }
  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0xffff
  ) {
    return true;
  }
  // ::/96 (deprecated IPv4-compatible IPv6)
  if (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0
  ) {
    return true;
  }
  // 64:ff9b::/96 (NAT64)
  if (
    g[0] === 0x0064 &&
    g[1] === 0xff9b &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0
  ) {
    return true;
  }
  // 64:ff9b:1::/48 (local-use NAT64)
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0x0001) {
    return true;
  }
  // 100::/64 (discard-only)
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) {
    return true;
  }
  // 2001:db8::/32 (documentation)
  if (g[0] === 0x2001 && g[1] === 0x0db8) {
    return true;
  }
  // 2002::/16 (6to4 can embed private IPv4)
  if (g[0] === 0x2002) {
    return true;
  }
  // fc00::/7 (ULA)
  if ((g[0] & 0xfe00) === 0xfc00) {
    return true;
  }
  // fe80::/10 (link-local)
  if ((g[0] & 0xffc0) === 0xfe80) {
    return true;
  }
  // fec0::/10 (deprecated site-local)
  if ((g[0] & 0xffc0) === 0xfec0) {
    return true;
  }
  // ff00::/8 (multicast)
  if ((g[0] & 0xff00) === 0xff00) {
    return true;
  }

  return false;
}

export function isBlockedIp(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) {
    return isBlockedIPv4(ip);
  }
  if (family === 6) {
    return isBlockedIPv6(ip);
  }
  return true;
}

function isBlockedHostname(hostname: string): boolean {
  if (!hostname || hostname.length > 253) {
    return true;
  }
  if (/[\s\x00-\x1f\x7f%]/.test(hostname)) {
    return true;
  }
  if (BLOCKED_EXACT_HOSTNAMES[hostname]) {
    return true;
  }
  for (let i = 0; i < BLOCKED_SUFFIX_HOSTNAMES.length; i++) {
    if (hostname.endsWith(BLOCKED_SUFFIX_HOSTNAMES[i])) {
      return true;
    }
  }
  return false;
}

interface ResolvedTarget {
  url: URL;
  address: string;
  family: 4 | 6;
}

interface ValidateOptions {
  allowedProtocols?: string[];
  allowedHosts?: string[];
  allowedHostCheck?: (hostname: string) => boolean;
}

export async function validateAndResolveUrl(
  rawUrl: string,
  options?: ValidateOptions
): Promise<ResolvedTarget> {
  if (!rawUrl || rawUrl.length > MAX_URL_LENGTH) {
    throw new ProxyError(400, 'Invalid URL');
  }
  if (/[\x00-\x1f\x7f]/.test(rawUrl)) {
    throw new ProxyError(400, 'Invalid URL');
  }

  const rawAuthorityHost = extractRawAuthorityHost(rawUrl);
  if (!rawAuthorityHost) {
    throw new ProxyError(400, 'Invalid URL');
  }
  if (hasNonCanonicalIpEncoding(rawAuthorityHost)) {
    throw new ProxyError(403, 'URL host is not allowed');
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ProxyError(400, 'Invalid URL');
  }

  const allowedProtocols =
    options && options.allowedProtocols
      ? options.allowedProtocols
      : ['http:', 'https:'];
  if (allowedProtocols.indexOf(parsed.protocol) === -1) {
    throw new ProxyError(400, 'Unsupported URL protocol');
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new ProxyError(400, 'Credentials in URL are not allowed');
  }

  const isStandardPort =
    parsed.port === '' ||
    (parsed.protocol === 'https:' && parsed.port === '443') ||
    (parsed.protocol === 'http:' && parsed.port === '80');
  if (!isStandardPort) {
    throw new ProxyError(403, 'URL port is not allowed');
  }

  const hostname = normalizeHostname(parsed.hostname);
  if (isBlockedHostname(hostname)) {
    throw new ProxyError(403, 'URL host is not allowed');
  }

  if (options && options.allowedHosts) {
    const allowed = options.allowedHosts.map(normalizeHostname);
    if (allowed.indexOf(hostname) === -1) {
      throw new ProxyError(403, 'URL host is not allowed');
    }
  }

  if (options && options.allowedHostCheck && !options.allowedHostCheck(hostname)) {
    throw new ProxyError(403, 'URL host is not in allowlist');
  }

  const ipFamily = net.isIP(hostname);
  if (ipFamily === 4 || ipFamily === 6) {
    if (isBlockedIp(hostname)) {
      throw new ProxyError(403, 'URL host is not allowed');
    }
    return { url: parsed, address: hostname, family: ipFamily };
  }

  let records: { address: string; family: number }[];
  try {
    records = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new ProxyError(502, 'Unable to resolve host');
  }

  if (!records || records.length === 0) {
    throw new ProxyError(502, 'Unable to resolve host');
  }

  for (let i = 0; i < records.length; i++) {
    if (isBlockedIp(records[i].address)) {
      throw new ProxyError(403, 'URL host resolves to a restricted address');
    }
  }

  const first = records[0];
  const family: 4 | 6 = first.family === 6 ? 6 : 4;
  return { url: parsed, address: first.address, family };
}

interface FetchSingleResult {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

function fetchPinned(
  target: ResolvedTarget,
  maxBytes: number,
  acceptHeader: string,
  timeoutMs: number
): Promise<FetchSingleResult> {
  return new Promise((resolve, reject) => {
    const transport = target.url.protocol === 'https:' ? https : http;
    const port = target.url.port
      ? Number(target.url.port)
      : target.url.protocol === 'https:'
      ? 443
      : 80;

    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      reject(new ProxyError(400, 'Invalid URL port'));
      return;
    }

    let settled = false;
    const timeoutSignal =
      typeof AbortSignal !== 'undefined' &&
      typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(timeoutMs)
        : undefined;

    let fallbackTimer: ReturnType<typeof setTimeout> | undefined;
    const fallbackController = timeoutSignal ? undefined : new AbortController();

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      if (fallbackTimer) {
        clearTimeout(fallbackTimer);
      }
      fn();
    };

    const req = transport.request(
      {
        protocol: target.url.protocol,
        hostname: target.url.hostname,
        port,
        path: target.url.pathname + target.url.search,
        method: 'GET',
        signal: timeoutSignal || (fallbackController ? fallbackController.signal : undefined),
        headers: {
          Host: target.url.host,
          'User-Agent': 'img-proxy/1.0',
          Accept: acceptHeader,
          'Accept-Encoding': 'identity',
        },
        // Pin DNS resolution to the validated IP to defeat DNS rebinding (TOCTOU)
        lookup: (_host, opts, cb) => {
          if (opts && opts.all) {
            (
              cb as unknown as (
                err: NodeJS.ErrnoException | null,
                addresses: { address: string; family: number }[]
              ) => void
            )(null, [{ address: target.address, family: target.family }]);
          } else {
            cb(null, target.address, target.family);
          }
        },
      },
      (res) => {
        const status = res.statusCode || 502;
        if (REDIRECT_STATUS_CODES[status]) {
          res.resume();
          finish(() =>
            resolve({
              status,
              headers: res.headers,
              body: Buffer.alloc(0),
            })
          );
          return;
        }

        const contentLengthHeader = res.headers['content-length'];
        if (typeof contentLengthHeader === 'string') {
          const declared = Number(contentLengthHeader);
          if (Number.isFinite(declared) && declared > maxBytes) {
            res.destroy();
            req.destroy();
            finish(() => reject(new ProxyError(413, 'Response too large')));
            return;
          }
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on('data', (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes > maxBytes) {
            res.destroy();
            req.destroy();
            finish(() => reject(new ProxyError(413, 'Response too large')));
            return;
          }
          chunks.push(chunk);
        });

        res.on('end', () => {
          finish(() =>
            resolve({
              status,
              headers: res.headers,
              body: Buffer.concat(chunks, totalBytes),
            })
          );
        });

        res.on('error', (err) => {
          finish(() => {
            if (err && err.name === 'AbortError') {
              reject(new ProxyError(504, 'Upstream request timed out'));
            } else {
              reject(new ProxyError(502, 'Failed to read upstream response'));
            }
          });
        });
      }
    );

    if (fallbackController) {
      fallbackTimer = setTimeout(() => {
        fallbackController.abort();
      }, timeoutMs);
    }

    req.on('error', (err) => {
      finish(() => {
        if (
          err &&
          (err.name === 'AbortError' || err.name === 'TimeoutError')
        ) {
          reject(new ProxyError(504, 'Upstream request timed out'));
        } else {
          reject(new ProxyError(502, 'Failed to fetch upstream resource'));
        }
      });
    });

    req.end();
  });
}

export interface SafeFetchOptions extends ValidateOptions {
  maxBytes?: number;
  timeoutMs?: number;
  maxRedirects?: number;
  acceptHeader?: string;
}

export interface SafeFetchResult {
  status: number;
  contentType: string;
  body: Buffer;
}

export function sanitizeImageMimeType(rawContentType: string | undefined): string | null {
  if (!rawContentType) {
    return null;
  }
  const base = rawContentType.split(';')[0].trim().toLowerCase();
  return SAFE_IMAGE_MIME_MAP[base] || null;
}

export async function fetchSafeExternal(
  initialUrl: string,
  options?: SafeFetchOptions
): Promise<SafeFetchResult> {
  const maxBytes = options && options.maxBytes ? options.maxBytes : MAX_IMAGE_BYTES;
  const timeoutMs =
    options && options.timeoutMs ? options.timeoutMs : REQUEST_TIMEOUT_MS;
  const maxRedirects =
    options && typeof options.maxRedirects === 'number'
      ? options.maxRedirects
      : MAX_REDIRECTS;
  const acceptHeader =
    options && options.acceptHeader
      ? options.acceptHeader
      : 'image/avif,image/webp,image/png,image/jpeg,image/gif,image/bmp,image/x-icon';

  let currentUrl = initialUrl;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const target = await validateAndResolveUrl(currentUrl, options);
    const res = await fetchPinned(target, maxBytes, acceptHeader, timeoutMs);

    if (REDIRECT_STATUS_CODES[res.status]) {
      if (hop === maxRedirects) {
        throw new ProxyError(502, 'Too many redirects');
      }
      const location = res.headers.location;
      if (!location || typeof location !== 'string') {
        throw new ProxyError(502, 'Invalid redirect response');
      }
      try {
        currentUrl = new URL(location, target.url.href).href;
      } catch {
        throw new ProxyError(502, 'Invalid redirect target');
      }
      continue;
    }

    const ctHeader = res.headers['content-type'];
    const contentType = Array.isArray(ctHeader) ? ctHeader[0] || '' : ctHeader || '';
    return {
      status: res.status,
      contentType,
      body: res.body,
    };
  }

  throw new ProxyError(502, 'Too many redirects');
}

export function sanitizeImagePathSegments(
  rawSegments: string | string[] | undefined
): string[] | null {
  if (!rawSegments) {
    return null;
  }
  const input = Array.isArray(rawSegments) ? rawSegments : [rawSegments];
  if (input.length === 0 || input.length > 20) {
    return null;
  }

  const sanitized: string[] = [];
  for (let i = 0; i < input.length; i++) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(input[i]);
    } catch {
      return null;
    }
    if (
      !decoded ||
      decoded === '.' ||
      decoded === '..' ||
      decoded.length > 255 ||
      /[\\/?#\x00-\x1f\x7f]/.test(decoded)
    ) {
      return null;
    }
    sanitized.push(encodeURIComponent(decoded));
  }
  return sanitized;
}

function parseBoundedInt(
  raw: string,
  min: number,
  max: number
): number | null {
  if (!/^\d+$/.test(raw)) {
    return null;
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    return null;
  }
  return n;
}

export function validateResizeParams(searchParams: URLSearchParams): void {
  const dimensionKeys = ['w', 'width', 'h', 'height', 'scale.width', 'scale.height', 'crop.width', 'crop.height'];
  for (let i = 0; i < dimensionKeys.length; i++) {
    const val = searchParams.get(dimensionKeys[i]);
    if (val !== null) {
      if (parseBoundedInt(val, 1, MAX_IMAGE_DIMENSION) === null) {
        throw new ProxyError(
          400,
          'Invalid dimension parameter (expected integer 1-' + MAX_IMAGE_DIMENSION + ')'
        );
      }
    }
  }

  const qualityKeys = ['q', 'quality'];
  for (let i = 0; i < qualityKeys.length; i++) {
    const val = searchParams.get(qualityKeys[i]);
    if (val !== null) {
      if (parseBoundedInt(val, MIN_IMAGE_QUALITY, MAX_IMAGE_QUALITY) === null) {
        throw new ProxyError(
          400,
          'Invalid quality parameter (expected integer 1-100)'
        );
      }
    }
  }
}

export function sanitizeSirvQueryParams(searchParams: URLSearchParams): URLSearchParams {
  validateResizeParams(searchParams);
  const safe = new URLSearchParams();

  const numericDimKeys = ['w', 'width', 'h', 'height', 'scale.width', 'scale.height', 'crop.width', 'crop.height'];
  for (let i = 0; i < numericDimKeys.length; i++) {
    const key = numericDimKeys[i];
    const val = searchParams.get(key);
    if (val !== null) {
      safe.set(key, String(parseBoundedInt(val, 1, MAX_IMAGE_DIMENSION)));
    }
  }

  const qualityKeys = ['q', 'quality'];
  for (let i = 0; i < qualityKeys.length; i++) {
    const key = qualityKeys[i];
    const val = searchParams.get(key);
    if (val !== null) {
      safe.set(key, String(parseBoundedInt(val, MIN_IMAGE_QUALITY, MAX_IMAGE_QUALITY)));
    }
  }

  const format = searchParams.get('format');
  if (format !== null) {
    const normalized = format.trim().toLowerCase();
    if (!ALLOWED_SIRV_FORMATS[normalized]) {
      throw new ProxyError(400, 'Invalid format parameter');
    }
    safe.set('format', normalized);
  }

  const scaleOption = searchParams.get('scale.option');
  if (scaleOption !== null) {
    const normalized = scaleOption.trim().toLowerCase();
    if (!ALLOWED_SIRV_SCALE_OPTIONS[normalized]) {
      throw new ProxyError(400, 'Invalid scale.option parameter');
    }
    safe.set('scale.option', normalized);
  }

  return safe;
}

interface RateLimitBucket {
  count: number;
  resetAt: number;
}

const MAX_RATE_LIMIT_ENTRIES = 5000;
const rateLimitStore = new Map<string, RateLimitBucket>();

function getClientIp(request: Request): string {
  const forwarded = request.headers.get('x-forwarded-for');
  if (forwarded) {
    const first = forwarded.split(',')[0].trim();
    if (first) {
      return first.slice(0, 64);
    }
  }
  const realIp = request.headers.get('x-real-ip');
  if (realIp) {
    return realIp.trim().slice(0, 64);
  }
  return 'unknown';
}

// Note: in-memory per-instance limiter; pair with edge/WAF or shared store (e.g. Redis) for global limits.
export function checkRateLimit(
  request: Request,
  namespace: string,
  maxRequests: number,
  windowMs: number
): NextResponse | null {
  const now = Date.now();
  const key = namespace + ':' + getClientIp(request);

  if (rateLimitStore.size >= MAX_RATE_LIMIT_ENTRIES) {
    rateLimitStore.forEach((bucket, bucketKey) => {
      if (bucket.resetAt <= now) {
        rateLimitStore.delete(bucketKey);
      }
    });
    if (rateLimitStore.size >= MAX_RATE_LIMIT_ENTRIES) {
      const oldestKey = rateLimitStore.keys().next().value;
      if (typeof oldestKey === 'string') {
        rateLimitStore.delete(oldestKey);
      }
    }
  }

  const existing = rateLimitStore.get(key);
  if (!existing || existing.resetAt <= now) {
    rateLimitStore.set(key, { count: 1, resetAt: now + windowMs });
    return null;
  }

  if (existing.count >= maxRequests) {
    const retryAfter = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
    return new NextResponse('Too many requests', {
      status: 429,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Retry-After': String(retryAfter),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      },
    });
  }

  existing.count += 1;
  return null;
}
