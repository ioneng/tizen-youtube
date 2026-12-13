'use strict';

const express = require('express');
const URL = require('url');

const { USER_SCRIPT, read } = require('./shipped.js');
const dev = require('../dev/index.js');
const postmortem = require('./postmortem.js');
const protection = require('./protection.js');
const containerAgent = require('./containerAgent.js');
const { upstream } = require('./knobs.js');
const { localOrigin, proxyPrefix } = require('./origin.js');
const { YOUTUBE_ORIGIN, routeFor, headersFor } = require('./route.js');
const { readText, send } = require('./sending.js');
const clients = require('./clients.js');
const { withoutQuery } = require('./redact.js');
const {
    rewriteAttestation, rewriteBody, rerouteAbr, rewriteSetCookie,
    hidesWatermark, withHiddenWatermark, rewriteStaticHosts
} = require('./rewrites.js');

// A cobalt.js that fails to load costs Evergreen's offers, never the proxy.
const cobalt = require('./cobaltIfItLoads.js')();

// Cobalt's own update check, read for the package it is offered.
const UPDATE_CHECK = 'https://tools.google.com/service/update2/json';

const TEXTUAL = ['text/html', 'application/json', 'javascript', 'text/css'];
const STRIPPED_HEADERS = ['content-encoding', 'content-length', 'transfer-encoding', 'alt-svc'];
const CSP_HEADER = 'content-security-policy';

// Inside the container this log is the only record of what was asked for, and it must not fill
// the partition.
const TRACE_LIMIT = 40;

const state = { traced: 0, refused: [] };

// Readable.destroy arrived in node 8.
const release = (stream) => (typeof stream.destroy === 'function' ? stream.destroy() : stream.unpipe().resume());

// Log only caption request metadata. Never record the URL, token values or subtitle text.
const captionTrace = (req, res, route, headers) => {
    const parsed = URL.parse(route.url, true);
    if (!/\/(?:api\/)?timedtext\/?$/.test(parsed.pathname || '')) return null;

    const query = parsed.query;
    const language = (value) => typeof value === 'string' && /^[a-zA-Z0-9-]{1,24}$/.test(value)
        ? value : '-';
    const source = language(query.lang);
    const target = language(query.tlang);
    const attestation = Object.prototype.hasOwnProperty.call(query, 'pot') ? 'present' : 'absent';
    const yesNo = (value) => value ? 'yes' : 'no';
    const format = ['json3', 'srv1', 'srv2', 'srv3', 'vtt', 'ttml'].indexOf(query.fmt) !== -1
        ? query.fmt : 'other';
    const client = ['TVHTML5', 'TVHTML5_SIMPLY_EMBEDDED_PLAYER', 'WEB', 'MWEB', 'ANDROID', 'IOS'].indexOf(query.c) !== -1
        ? query.c : 'other';
    const cookieNames = String(headers.cookie || '').split(';').map((entry) => entry.trim().split('=')[0]);
    const session = ['SID', 'SAPISID', '__Secure-1PAPISID', '__Secure-3PAPISID', '__Secure-1PSID', '__Secure-3PSID']
        .some((name) => cookieNames.indexOf(name) !== -1);
    const visitor = ['VISITOR_INFO1_LIVE', 'VISITOR_PRIVACY_METADATA'].some((name) => cookieNames.indexOf(name) !== -1)
        || !!headers['x-goog-visitor-id'];
    const metadata = `format=${format} client=${client} `
        + `potContext=${yesNo(Object.prototype.hasOwnProperty.call(query, 'potc'))} `
        + `hasCookies=${yesNo(headers.cookie)} sessionCookie=${yesNo(session)} `
        + `authHeader=${yesNo(headers.authorization)} visitorContext=${yesNo(visitor)} `
        + `youtubeOrigin=${yesNo(headers.origin === YOUTUBE_ORIGIN)} `
        + `hasReferer=${yesNo(headers.referer)}`;
    const trace = { status: '-', type: '-', bytes: 0, logged: false, retry: 'no', errorPage: '-' };

    const finish = (outcome) => {
        if (trace.logged) return;
        trace.logged = true;
        postmortem.note('captions', `${req.method} source=${source} target=${target} `
            + `attestation=${attestation} upstream=${trace.status} proxy=${res.statusCode} `
            + `type=${trace.type} bytes=${trace.bytes} ${outcome} ${metadata} `
            + `retryAfter=${trace.retry} errorPage=${trace.errorPage}`);
    };
    res.once('finish', () => finish('finished'));
    res.once('close', () => finish('closed'));

    return {
        response: (response) => {
            trace.status = response.status;
            const type = (response.headers.get('content-type') || '').split(';')[0].trim();
            trace.type = /^[a-zA-Z0-9.+_-]+\/[a-zA-Z0-9.+_-]+$/.test(type) ? type : '-';
            trace.retry = yesNo(response.headers.get('retry-after'));
        },
        errorBody: (text) => {
            if (trace.status !== 429 || trace.type !== 'text/html') return;
            trace.errorPage = /unusual traffic|recaptcha|captcha/i.test(text) ? 'challenge'
                : /too many requests|rate.limit/i.test(text) ? 'rate-limit' : 'other-html';
        },
        bytes: (count) => { trace.bytes += count; }
    };
};

// A wildcard is refused for a request that carries cookies.
const allowOrigin = (req, res) => {
    const asked = req.get('origin');
    res.setHeader('Access-Control-Allow-Origin', asked || '*');
    if (asked) res.setHeader('Access-Control-Allow-Credentials', 'true');
};

const create = () => {
    const app = express();

    app.use((req, res, next) => {
        // Ahead of the guard below, which stops once enough has been traced.
        const agent = req.headers['user-agent'];
        if (containerAgent.remember(agent)) postmortem.note('cobalt', `agent: ${agent}`);

        const watching = dev.journal.wanted();
        const tracing = state.traced < TRACE_LIMIT;
        if (!watching && !tracing) return next();

        const path = String(req.url || req.originalUrl);
        const ours = path.indexOf('/__tube/') === 0;
        const asked = `${req.method} ${path.slice(0, 150)}`;

        // Our own /__tube/ requests would drown the page's in the journal.
        if (watching && !ours) dev.journal.service('asked', asked);

        if (tracing && !ours) {
            state.traced += 1;
            res.on('finish', () => postmortem.note('req',
                `${req.method} ${req.headers.host || '?'}${withoutQuery(path).slice(0, 110)} → ${res.statusCode}`));
        }

        return next();
    });

    // A credentialed preflight reads `*` as a refusal.
    app.use((req, res, next) => {
        const asked = req.get('origin');
        const ours = asked === YOUTUBE_ORIGIN || asked === localOrigin();

        res.setHeader('Access-Control-Allow-Origin', ours ? asked : '*');
        if (ours) res.setHeader('Access-Control-Allow-Credentials', 'true');

        if (req.method !== 'OPTIONS') return next();

        res.setHeader('Vary', 'Origin, Access-Control-Request-Headers');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS, PUT, PATCH, DELETE');
        res.setHeader('Access-Control-Allow-Headers', req.get('access-control-request-headers') || '*');
        res.setHeader('Access-Control-Max-Age', '86400');

        return res.status(200).end();
    });

    app.get('/__tube/userScript.js', (_, res) => {
        try {
            res.type('application/javascript').send(read(USER_SCRIPT));
        } catch (e) {
            postmortem.note('userscript', e);
            res.status(500).type('application/javascript')
                .send(`console.error(${JSON.stringify(`tube: no userscript available - ${e.message}`)});`);
        }
    });

    dev.pageRoutes(app);

    return app;
};
const copyHeaders = (req, res, response, route) => {
    const raw = response.headers.raw();

    Object.keys(raw).forEach((key) => {
        const lower = key.toLowerCase();

        if (STRIPPED_HEADERS.indexOf(lower) !== -1) return;

        // YouTube's policy names hosts that only work on its own origin; index.js sets ours.
        if (lower === CSP_HEADER) return;

        if (route.isBypass && lower === 'access-control-allow-origin') return;

        // Served over plain HTTP as ourselves, where a __Secure- cookie is refused as it stands.
        if (lower === 'set-cookie' && Array.isArray(raw[key])) {
            res.setHeader('Set-Cookie', rewriteSetCookie(raw[key]));
            return;
        }

        res.setHeader(key, response.headers.get(key));
    });

    allowOrigin(req, res);

    // SABR redirects between googlevideo hosts, and a hop that leaves the bypass fails CORS.
    const movedTo = response.status >= 300 && response.status < 400 && response.headers.get('location');
    if (route.isBypass && movedTo && /^https?:\/\//.test(movedTo)) {
        res.setHeader('Location', proxyPrefix() + movedTo);
    }
};

// Must be called after every other route is registered.
const attachFallback = (app) => {
    app.all('*', (req, res) => {
        // A failed initplayback makes the client fall back to a plain player response.
        if (upstream.onesie === 'fail' && req.url.indexOf('initplayback') !== -1) {
            dev.journal.service('onesie', `refused ${req.method}`);
            return res.status(502).end();
        }

        // Anyone else on the LAN would otherwise have an open relay into the home network.
        if (!clients.fromThisTv(req)) {
            if (state.refused.indexOf(clients.remoteOf(req)) === -1) {
                state.refused = state.refused.concat([clients.remoteOf(req)]).slice(-20);
                postmortem.note('refused', `${clients.remoteOf(req)} asked for ${req.method} ${withoutQuery(req.path).slice(0, 80)}`);
            }
            return res.status(403).type('text/plain').send('tube: only this TV may use the proxy');
        }

        const route = routeFor(req);

        if (route.isBypass && !clients.bypassAllows(route.host)) {
            postmortem.note('refused', `the bypass to ${route.host}, which is not one of Google's hosts`);
            return res.status(403).type('text/plain').send('tube: the bypass only reaches Google');
        }

        // Served as ourselves, the page has to say so in its own URL before kabuki reads it.
        if (req.path === '/tv' && !hidesWatermark(req.url)) {
            return res.redirect(302, withHiddenWatermark(req.url));
        }

        const headers = headersFor(req, route);
        const captions = captionTrace(req, res, route, headers);

        // An unhandled 'error' on the response socket is an uncaught exception, and the postmortem
        // handler answers those by exiting.
        res.on('error', () => res.destroy());

        // The container answers a hung page by retrying for ever behind a network error.
        const fail = (what, error) => {
            postmortem.note('upstream', `${what} on ${withoutQuery(route.url).slice(0, 90)}: ${postmortem.describe(error)}`);
            dev.journal.service('failed', `${what} ${route.url.slice(0, 110)}`);

            if (res.headersSent) return res.destroy();
            return res.status(500).type('text/plain').send(`tube: ${what}`);
        };

        return send(route.url, req, headers)
            .then((response) => {
                if (route.isBypass) dev.journal.service('answered', `${response.status} ${route.url.slice(0, 110)}`);

                if (captions) captions.response(response);
                const contentType = response.headers.get('content-type') || '';
                const textual = TEXTUAL.some((type) => contentType.indexOf(type) !== -1);

                if (!textual) {
                    res.status(response.status);
                    copyHeaders(req, res, response, route);

                    if (!response.body) return res.end();

                    // A break after the viewer dropped the stream is our own release, not upstream's.
                    const dropped = { yes: false };
                    res.on('close', () => {
                        dropped.yes = true;
                        release(response.body);
                    });
                    response.body.on('error', (error) => {
                        if (!dropped.yes) fail('upstream stream broke', error);
                    });
                    protection.watch(route.url, response.body);

                    if (captions) response.body.on('data', (chunk) => captions.bytes(chunk.length));
                    return response.body.pipe(res);
                }

                return readText(response, route.url, req, headers).then(({ response: source, text }) => {
                    if (captions) {
                        captions.response(source);
                        captions.bytes(Buffer.byteLength(text, 'utf8'));
                        captions.errorBody(text);
                    }
                    if (cobalt && route.url.indexOf(UPDATE_CHECK) === 0) cobalt.heardOffer(text);

                    res.status(source.status);
                    copyHeaders(req, res, source, route);

                    const html = rewriteBody(text, req.url);

                    // Attestation is reached through us unless the page's own hooks do it.
                    const injected = upstream.nativeProxyPatches ? html : rewriteAttestation(html);

                    // Engine-loaded statics must not inherit our http origin.
                    const served = rewriteStaticHosts(injected);

                    const abr = upstream.abrThroughService && route.url.indexOf('/youtubei/v1/player') !== -1;

                    res.send(abr ? rerouteAbr(served) : served);
                });
            })
            .catch((error) => fail('upstream failed', error));
    });

    return app;
};
const retrace = () => {
    state.traced = 0;
};

module.exports = { create, attachFallback, retrace };
