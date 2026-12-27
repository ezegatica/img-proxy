import { NextResponse } from 'next/server';
import {
  IMAGE_SECURITY_HEADERS,
  MAX_IMAGE_BYTES,
  ProxyError,
  checkRateLimit,
  errorResponse,
  fetchSafeExternal,
  sanitizeImageMimeType,
  sanitizeImagePathSegments,
  sanitizeSirvQueryParams,
} from '@/lib/security';

export const runtime = 'nodejs';

const SIRV_CUADROS_BASE = 'https://gatica.sirv.com/public/cuadros/';

export async function GET(
  request: Request,
  { params }: { params: { img: string | string[] } }
) {
  const rateLimited = checkRateLimit(request, 'cuadros-img', 120, 60_000);
  if (rateLimited) {
    return rateLimited;
  }

  const segments = sanitizeImagePathSegments(params.img);
  if (!segments) {
    return errorResponse(400, 'Invalid image path');
  }

  try {
    const { searchParams } = new URL(request.url);
    const safeQuery = sanitizeSirvQueryParams(searchParams);
    const targetUrl = new URL(segments.join('/'), SIRV_CUADROS_BASE);

    if (
      targetUrl.origin !== 'https://gatica.sirv.com' ||
      !targetUrl.pathname.startsWith('/public/cuadros/')
    ) {
      return errorResponse(400, 'Invalid image path');
    }

    targetUrl.search = safeQuery.toString();

    const upstream = await fetchSafeExternal(targetUrl.href, {
      allowedProtocols: ['https:'],
      allowedHosts: ['gatica.sirv.com'],
      maxBytes: MAX_IMAGE_BYTES,
    });

    if (upstream.status === 404) {
      return errorResponse(404, 'Not found');
    }
    if (upstream.status < 200 || upstream.status >= 300) {
      return errorResponse(502, 'Upstream returned an error');
    }

    const safeMime = sanitizeImageMimeType(upstream.contentType);
    if (!safeMime) {
      return errorResponse(415, 'Unsupported or non-image content type');
    }

    return new NextResponse(new Uint8Array(upstream.body), {
      headers: {
        'Content-Type': safeMime,
        'Cache-Control': 'public, max-age=31536000, immutable',
        ...IMAGE_SECURITY_HEADERS,
      },
    });
  } catch (err) {
    if (err instanceof ProxyError) {
      return errorResponse(err.status, err.message);
    }
    return errorResponse(502, 'Failed to fetch image');
  }
}
