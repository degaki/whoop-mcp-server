// One JSON line per request on stdout (docker logs whoop-mcp).
//
// Privacy rules (health data + OAuth secrets):
// - Only req.path is logged, never the query string (/callback carries the WHOOP
//   `code`; /oauth/authorize carries OAuth parameters).
// - Never log header values other than user-agent, and never body values.
// - For /oauth/register and /oauth/token only: body field NAMES and the error
//   reason. The reason comes from the `error`/`error_description` this server
//   returns (fixed strings in our code) or, for exceptions, the error's
//   name/code/type, never its message (JSON parse errors embed body snippets).

import type { ErrorRequestHandler, Request, RequestHandler, Response } from 'express';

const DETAILED_PATHS = new Set(['/oauth/register', '/oauth/token']);
const MAX_FIELDS = 30;
const MAX_LEN = 200;

function clip(value: unknown, max = MAX_LEN): string {
	return String(value).slice(0, max);
}

function bodyFieldNames(req: Request): string[] {
	const body: unknown = req.body;
	if (!body || typeof body !== 'object' || Array.isArray(body)) return [];
	return Object.keys(body).slice(0, MAX_FIELDS).map(k => clip(k, 64));
}

function exceptionReason(err: unknown): string {
	if (!err || typeof err !== 'object') return 'exception';
	const e = err as { name?: unknown; code?: unknown; type?: unknown };
	return [e.name, e.code, e.type].filter(v => typeof v === 'string' && v).map(v => clip(v, 64)).join(':') || 'exception';
}

export const requestLogger: RequestHandler = (req, res, next) => {
	const start = Date.now();
	const detailed = DETAILED_PATHS.has(req.path);

	if (detailed) {
		const originalJson = res.json.bind(res);
		res.json = ((body: unknown) => {
			// errorHandler may already have recorded the real cause; keep it.
			if (res.statusCode >= 400 && res.locals.errorReason === undefined && body && typeof body === 'object') {
				const b = body as { error?: unknown; error_description?: unknown };
				if (b.error !== undefined) {
					res.locals.errorReason = clip(
						b.error_description !== undefined ? `${b.error}: ${b.error_description}` : b.error,
					);
				}
			}
			return originalJson(body);
		}) as Response['json'];
	}

	res.on('finish', () => {
		const entry: Record<string, unknown> = {
			time: new Date().toISOString(),
			method: req.method,
			path: clip(req.path),
			status: res.statusCode,
			ms: Date.now() - start,
			user_agent: clip(req.headers['user-agent'] ?? ''),
		};
		if (detailed) {
			entry.body_fields = bodyFieldNames(req);
			if (res.statusCode >= 400) entry.error = res.locals.errorReason ?? 'unknown';
		}
		process.stdout.write(`${JSON.stringify(entry)}\n`);
	});

	next();
};

// Final error handler: replaces Express's default HTML/stack-trace response with
// a generic JSON one, and records a safe reason for the request log.
export const errorHandler: ErrorRequestHandler = (err, _req, res, next) => {
	if (res.headersSent) {
		next(err);
		return;
	}
	const e = err as { status?: unknown; statusCode?: unknown };
	const raw = Number(e?.status ?? e?.statusCode);
	const status = raw >= 400 && raw < 600 ? raw : 500;
	res.locals.errorReason = exceptionReason(err);
	res.status(status).json({ error: status < 500 ? 'invalid_request' : 'server_error' });
};
