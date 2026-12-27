import { NextResponse } from 'next/server';
import {
  IMAGE_SECURITY_HEADERS,
  MAX_IMAGE_BYTES,
  ProxyError,
  checkRateLimit,
  errorResponse,
  fetchSafeExternal,
  isAllowedProxyHost,
  sanitizeImageMimeType,
  validateResizeParams,
} from '@/lib/security';

export const runtime = 'nodejs';

export async function GET(request: Request) {
  const rateLimited = checkRateLimit(request, 'proxy', 60, 60_000);
  if (rateLimited) {
    return rateLimited;
  }

  const { searchParams } = new URL(request.url);
  const url = searchParams.get('url');

  if (!url) {
    return errorResponse(400, 'url is required');
  }

  try {
    validateResizeParams(searchParams);

    const upstream = await fetchSafeExternal(url, {
      allowedProtocols: ['https:'],
      allowedHostCheck: isAllowedProxyHost,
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
    return errorResponse(502, 'Failed to proxy image');
  }
}
