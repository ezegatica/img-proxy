import { NextResponse } from 'next/server';
import {
  MAX_HTML_BYTES,
  ProxyError,
  checkRateLimit,
  errorResponse,
  fetchSafeExternal,
} from '@/lib/security';

export const runtime = 'nodejs';

const CUADROS_INDEX_URL = 'https://gatica.sirv.com/public/cuadros';

export async function GET(request: Request) {
  const rateLimited = checkRateLimit(request, 'cuadros-index', 60, 60_000);
  if (rateLimited) {
    return rateLimited;
  }

  try {
    const upstream = await fetchSafeExternal(CUADROS_INDEX_URL, {
      allowedProtocols: ['https:'],
      allowedHosts: ['gatica.sirv.com'],
      maxBytes: MAX_HTML_BYTES,
      acceptHeader: 'text/html',
    });

    if (upstream.status === 404) {
      return errorResponse(404, 'Not found');
    }
    if (upstream.status < 200 || upstream.status >= 300) {
      return errorResponse(502, 'Upstream returned an error');
    }

    const mime = upstream.contentType.split(';')[0].trim().toLowerCase();
    if (mime !== 'text/html') {
      return errorResponse(415, 'Unexpected upstream content type');
    }

    const html = upstream.body.toString('utf8');
    const replacedHtml = html
      .replace(
        /https?:\/\/gatica\.sirv\.com\/public\/cuadros\//g,
        'https://i.ezegatica.com/cuadros/'
      )
      .replace(
        /gatica\.sirv\.com\/public\/cuadros\//g,
        'i.ezegatica.com/cuadros/'
      );

    return new NextResponse(replacedHtml, {
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'public, max-age=0, must-revalidate',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Content-Security-Policy':
          "default-src 'none'; img-src 'self' https://gatica.sirv.com https://i.ezegatica.com data:; style-src 'unsafe-inline' https://gatica.sirv.com; font-src https://gatica.sirv.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      },
    });
  } catch (err) {
    if (err instanceof ProxyError) {
      return errorResponse(err.status, err.message);
    }
    return errorResponse(502, 'Failed to fetch directory listing');
  }
}
