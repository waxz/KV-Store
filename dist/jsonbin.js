import {
    encryptData,
    decryptData,
    arrayBufferToBase64,
    base64ToUint8Array,
    encryptBytes,
    ENCRYPTION_OVERHEAD,
    decryptStored,
    utf8ToBase64,
    base64ToUtf8,
    sanitizeFilename,
    generateToken,
    jsonOK,
    jsonError,
    handleCORS,
    isOriginAllowed,
    processRequest,
    getCORSHeaders,
    forwardRequest,
    addCORSHeaders,
    bufferToText,
    timingSafeEqual
} from './helpers.js';

import { checkRateAndBan, recordAuthResult } from './security.js';
// Define your parameters globally or pull them from an external configuration file
const securityOptions = {
  rateLimit: 120,         // Requests per minute; the UI uses several per action
  maxAuthFails: 3,        // Lower tolerance for bad login attempts
  banDuration: 60000     // Shorter ban duration (1 minutes in ms)
};

export async function handleRequest(request, env) {
    const JSONBIN = env.JSONBIN;
    if (!JSONBIN) return jsonError("Missing env.JSONBIN", 500);

    const APIKEY = env.APIKEYSECRET;
    if (!APIKEY) return jsonError("Missing env.APIKEYSECRET", 500);

    if (request.method === 'OPTIONS') {
        return handleCORS(request, env);
    }

    // 1. Initial Gatekeeping: Rate limits & pre-existing bans

    const rateCheck = checkRateAndBan(request, securityOptions);
    if (rateCheck instanceof Response) return rateCheck;

    try {
        const urlObj = new URL(request.url);
        const originPathname = urlObj.pathname;
        const { searchParams } = urlObj;

        const forwardPath = `/_forward/${APIKEY}`;
        const urlSplitMarker = env.URLSPLIT || "/urlsplit";
        const isForward = originPathname.startsWith(forwardPath);
        let pathname = originPathname;
        let forwardPathname = "/";

        if (isForward) {
            pathname = originPathname.slice(forwardPath.length);
            if (pathname.includes(urlSplitMarker)) {
                const [jsonbinPath, targetPath] = pathname.split(urlSplitMarker);
                pathname = jsonbinPath;
                forwardPathname = targetPath || "/";
            }
        }

        if (pathname.endsWith("/") && pathname.length > 1) {
            pathname = pathname.slice(0, -1);
        }

        const headers = request.headers;
        const crypt = searchParams.get("c");
        const q = searchParams.get("q");
        const sParam = searchParams.get("s");
        const listFlag = searchParams.has("list");
        const encbase64 = searchParams.has("b64");
        const redirect = searchParams.has("redirect") || searchParams.has("r");
        const isJson = pathname.endsWith(".json");



        if (pathname.startsWith("/_s/")) {
            return await handleTokenDownload(request, env);
        }

        if (isForward) {
            return await handleForward(pathname, forwardPathname, request, env, { crypt, q });
        }

        const authHeader = headers.get("Authorization");
        const keyFromQuery = searchParams.get("key");
        const expectedHeader = `Bearer ${APIKEY}`;

        if (authHeader && !timingSafeEqual(authHeader, expectedHeader)) {
            recordAuthResult(request, false, securityOptions);
            return jsonError("Authorization Failed: Invalid Authorization header", 401);
        } else if (keyFromQuery && !timingSafeEqual(keyFromQuery, APIKEY)) {
            recordAuthResult(request, false, securityOptions);
            return jsonError("Authorization Failed: Invalid key", 401);
        } else if (!authHeader && !keyFromQuery) {
            recordAuthResult(request, false, securityOptions);
            return jsonError("Authorization Failed: Missing Authorization or key", 401);
        }
        recordAuthResult(request, true, securityOptions);




        if (listFlag) {
            return await handleList(searchParams, env);
        }

        if (request.method === "GET") {
            return await handleGet(pathname, env, { sParam, q, crypt, encbase64, redirect, isJson, searchParams });
        }

        if (request.method === "POST" || request.method === "PATCH") {
            return await handleStore(pathname, request, env, { sParam, q, crypt, encbase64, isJson });
        }

        if (request.method === "DELETE") {
            const { metadata } = await env.JSONBIN.getWithMetadata(pathname, "arrayBuffer");
            await env.JSONBIN.delete(pathname);
            await dropShare(env, metadata);
            return jsonOK({ deleted: true });
        }

        return jsonError("Method Not Allowed", 405);

    } catch (err) {
        console.error('[ERROR]', err.message, err.stack);
        return jsonError("Internal Server Error", 500);
    }
}

// Cloudflare KV limits.
const MAX_VALUE_BYTES = 25 * 1024 * 1024;
const MAX_METADATA_BYTES = 1024;
// Encryption adds to the size, so the largest input is below the value limit.
const MAX_ENCRYPTED_FILE_BYTES = MAX_VALUE_BYTES - ENCRYPTION_OVERHEAD;
// Encrypted JSON is stored as base64 text: 4 bytes for every 3, after
// 42 bytes of salt, IV and separators and a 16-byte authentication tag.
const MAX_ENCRYPTED_JSON_BYTES = Math.floor((MAX_VALUE_BYTES - 42) / 4) * 3 - 16;
const tooLarge = (limit) =>
    jsonError(`File is too large (limit ${limit} bytes)`, 413);
const metadataTooLarge = (meta) =>
    new TextEncoder().encode(JSON.stringify(meta)).length > MAX_METADATA_BYTES;

// A share link carries a random ID. KV maps the ID to the item, and the item's
// metadata names its one live ID, so a new share, rename or delete revokes the
// old link. Item keys start with "/", so no request path can reach a record.
const SHARE_RECORD = "share:";

// 96 random bits as 16 URL-safe characters: too many to guess.
function newShareId() {
    const bytes = crypto.getRandomValues(new Uint8Array(12));
    return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_");
}

async function dropShare(env, meta) {
    if (meta?.shareId) await env.JSONBIN.delete(SHARE_RECORD + meta.shareId);
}

// ============================================================
// HANDLER FUNCTIONS
// ============================================================

async function handleForwardRequest(request, env, result, forwardPathname) {

    let text = bufferToText(result.value);
    let config;
    try { config = JSON.parse(text); } catch (e) { return jsonError("Invalid Config", 500); }

    let targetUrl = config.url || null;
    if (!targetUrl) return jsonError("No target URL", 404);

    const forwardConfig = {
        targetUrl: targetUrl,
        forwardPathname: forwardPathname,
        allowedOrigins: ['*'],
        secret: env.APIKEYSECRET,
        timeout: 100000
    };

    const processedRequest = await processRequest(request, forwardConfig);
    const response = await forwardRequest(processedRequest, forwardConfig);

    const content_type = response.headers.get("content-type");
    if (content_type && content_type.includes("text/html")) {
        return new Response(null, {
            status: 302,
            headers: { "Location": processedRequest.url, "Cache-Control": "no-store" }
        });
    }
    return addCORSHeaders(response, request, forwardConfig);

}

// Link format: /_s/<id>[.<code>][/path to forward]
async function handleTokenDownload(request, env) {
    const { pathname } = new URL(request.url);
    const segment = pathname.slice("/_s/".length).split("/")[0];
    const dot = segment.indexOf(".");
    const id = dot === -1 ? segment : segment.slice(0, dot);
    let shareCode = "";
    try {
        if (dot !== -1) shareCode = decodeURIComponent(segment.slice(dot + 1));
    } catch (e) {
        return jsonError("Invalid share link", 404);
    }

    const path = /^[A-Za-z0-9_-]{16}$/.test(id)
        ? await env.JSONBIN.get(SHARE_RECORD + id)
        : null;
    if (!path) {
        recordAuthResult(request, false, securityOptions);
        return jsonError("Invalid share link", 404);
    }

    const result = await env.JSONBIN.getWithMetadata(path, "arrayBuffer");
    if (!result || !result.value) return jsonError("Source item not found", 404);
    const newMeta = result.metadata || {};

    // Only the item's current, explicitly enabled share works.
    if (newMeta.shareId !== id || !(newMeta.expiresSec >= 1)) {
        return jsonError("Share is Disabled", 404);
    }
    if (!timingSafeEqual(shareCode, newMeta.code)) {
        recordAuthResult(request, false, securityOptions);
        return jsonError("shareCode is Wrong", 404);
    }

    const shared_ok = newMeta.expiresSec == 1 ||
        (Date.now() - newMeta.shareActivateStamp) / 1000 <= newMeta.expiresSec;

    if (shared_ok) {

            const filename = sanitizeFilename(newMeta.filename || path.split("/").pop() || "data");

            let forwardPathname = pathname.slice("/_s/".length + segment.length);
            const forward = forwardPathname !== "";


            if (!forward) {

                forwardPathname = "/";

                let config = null;
                let config_url = null;
                try {
                    let text = bufferToText(result.value);
                    config = JSON.parse(text); config_url = config.url || null;
                } catch (e) { config = null }

                if (!config_url) {

                    // Share links are read-only.
                    if (request.method !== "GET" && request.method !== "HEAD") {
                        return jsonError("Method Not Allowed", 405);
                    }

                    return new Response(result.value, {
                        headers: {
                            "Content-Type": newMeta.filetype,
                            "Content-Disposition": `attachment; filename="file"; filename*=UTF-8''${encodeURIComponent(filename)}`,
                            "Content-Length": String(result.value.byteLength || 0),
                            "Cache-Control": "no-store"
                        }
                    });
                }

            }

            return handleForwardRequest(request, env, result, forwardPathname);
    }

    return jsonError("shareCode Expires", 404);
}

async function handleForward(pathname, forwardPathname, request, env, { crypt, q }) {
    const result = await env.JSONBIN.getWithMetadata(pathname, "arrayBuffer");
    if (!result?.value) return jsonError(`Forward config not found`, 404);
    return handleForwardRequest(request, env, result, forwardPathname);

}

async function handleList(searchParams, env) {
    const keys = [];
    let cursor;
    do {
        const page = await env.JSONBIN.list({ cursor });
        keys.push(...page.keys);
        cursor = page.list_complete ? undefined : page.cursor;
    } while (cursor);

    const items = [];
    for (const key of keys) {
        if (key.name.startsWith(SHARE_RECORD)) continue;
        const meta = key.metadata || {};
        items.push({
            name: key.name,
            size: meta.size || "?",
            filetype: meta.filetype || "json/raw",
            filename: meta.filename || "-",
            shareLink: meta.shareId ? meta.shareLink : "",
            code: meta.code || "",
            expiresSec: meta.expiresSec ?? "",
            shareActivateStamp: meta.shareActivateStamp || "",
            encrypted: meta.crypt ? "yes" : "no",
            note: meta.note || ""
        });
    }

    if (searchParams.has("json_response")) {
        return jsonOK(items);
    } else {
        const header = `${"name".padEnd(20)}  ${"filename".padEnd(20)}  ${"filetype".padEnd(20)}  ${"encrypted".padEnd(10)}\n${"-".repeat(80)}\n`;
        const rows = items.map(r => `${r.name.padEnd(20)}  ${r.filename.padEnd(20)}  ${r.filetype.padEnd(25)}  ${r.encrypted.padEnd(10)}  ${r.size}`).join("\n");
        return new Response(header + rows + "\n", { headers: { "Content-Type": "text/plain" } });
    }
}

async function handleGet(pathname, env, { sParam, q, crypt, encbase64, redirect, isJson, searchParams }) {
    let storeHint = sParam || "raw";
    if (q || isJson || redirect) storeHint = "json";
    const isRaw = storeHint === "raw";
    const wantDownload = searchParams.has("download") || searchParams.has("dl");
    // A share is created only when share settings are given; a plain
    // download returns the file and leaves any existing share untouched.
    const wantShare = wantDownload &&
        ["expires", "code", "json_response"].some((p) => searchParams.has(p));

    if (!isRaw) {
        const result = await env.JSONBIN.getWithMetadata(pathname, "arrayBuffer");
        if (!result?.value) return jsonError(`${pathname} Not Found`, 404);

        let text = bufferToText(result.value);
        const meta = result.metadata || {};

        try {
            if (meta.crypt) {
                if (!crypt) return jsonError(`${pathname} is encrypted`, 403);
                text = bufferToText(await decryptStored(result.value, crypt));
            }
        } catch (error) {
            return jsonError(`Decryption failed`, 401);
        }

        let json;
        try { json = JSON.parse(text); } catch (e) { return jsonError(`${pathname} is not valid JSON`, 400); }

        if (wantShare) {
            return createDownloadToken(pathname, "application/json", searchParams, env, crypt);
        }
        if (wantDownload) {
            const name = searchParams.get("filename") || meta.filename || pathname.split("/").pop() || "file";
            return new Response(text, {
                headers: {
                    "Content-Type": "application/json",
                    "Content-Disposition": `attachment; filename="file"; filename*=UTF-8''${encodeURIComponent(name)}`,
                    "Cache-Control": "no-store"
                }
            });
        }

        if (redirect) {
            const url = (q && json[q]) || json.url;
            return new Response(null, { status: 302, headers: { "Location": url, "Cache-Control": "no-store" } });
        }

        if (q) {
            if (!json.hasOwnProperty(q)) return jsonError(`Field '${q}' not found`, 404);
            let fieldText = String(json[q]);
            if (encbase64) fieldText = base64ToUtf8(fieldText);
            return new Response(fieldText, { headers: { "Content-Type": "text/plain" } });
        }

        return new Response(text, { headers: { "Content-Type": "application/json" } });
    }

    const result = await env.JSONBIN.getWithMetadata(pathname, "arrayBuffer");
    if (!result?.value) return jsonError(`${pathname} Not Found`, 404);

    let value = result.value;
    const meta = result.metadata || {};
    const filetype = meta.filetype || "application/octet-stream";
    let filename = searchParams.get("filename") || meta.filename || pathname.split("/").pop() || "file";

    try {
        if (meta.crypt) {
            if (!crypt) return jsonError(`${pathname} is encrypted`, 403);
            value = await decryptStored(value, crypt);
        }
    } catch (error) {
        return jsonError(`Decryption failed`, 401);
    }

    if (wantShare) {
        return createDownloadToken(pathname, filetype, searchParams, env, crypt, filename);
    }

    return new Response(value, {
        headers: {
            "Content-Type": filetype,
            "Content-Disposition": `attachment; filename="file"; filename*=UTF-8''${encodeURIComponent(filename)}`,
            "Content-Length": String(value.byteLength || 0),
            "Cache-Control": "no-store"
        }
    });
}

async function handleStore(pathname, request, env, { sParam, q, crypt, encbase64, isJson }) {
    const { searchParams } = new URL(request.url);
    const contentType = request.headers.get("content-type") || "";
    let filename = searchParams.get("filename") || pathname.split("/").pop() || "file";
    filename = filename.trim();

    // RENAME
    if (searchParams.has("rename_to")) {
        const newPath = searchParams.get("rename_to").trim();

        if (!newPath || !newPath.startsWith("/") || newPath.startsWith("//")) {
            return jsonError("New path must start with /", 400);
        }
        if (newPath === pathname) {
            return jsonError("New path is same as current", 400);
        }

        const destExists = await env.JSONBIN.get(newPath);
        if (destExists && !searchParams.has("force")) {
            return jsonError("Destination already exists. Use ?force=true to overwrite.", 409);
        }

        const result = await env.JSONBIN.getWithMetadata(pathname, "arrayBuffer");
        if (!result || !result.value) return jsonError("Source item not found", 404);

        let newMeta = result.metadata || {};
        await dropShare(env, newMeta);
        if (destExists) {
            const target = await env.JSONBIN.getWithMetadata(newPath, "arrayBuffer");
            await dropShare(env, target.metadata);
        }
        newMeta.shareId = null;
        newMeta.filename = searchParams.get("filename")?.trim() || newMeta.filename || filename;
        newMeta.code = null;
        newMeta.shareLink = null;
        newMeta.shareActivateStamp = null;
        newMeta.expiresSec = null;

        await env.JSONBIN.put(newPath, result.value, { metadata: newMeta });
        await env.JSONBIN.delete(pathname);

        return jsonOK({ renamed: true, from: pathname, to: newPath });
    }

    // SET TYPE
    if (searchParams.has("set_type")) {
        const newType = searchParams.get("set_type");
        const result = await env.JSONBIN.getWithMetadata(pathname, "arrayBuffer");
        if (!result || !result.value) return jsonError("Item not found", 404);

        const meta = result.metadata || {};
        meta.filetype = newType;

        await env.JSONBIN.put(pathname, result.value, { metadata: meta });
        return jsonOK({ ok: true, type: newType, message: "Type updated" });
    }

    // SET NAME
    if (searchParams.has("set_name")) {
        const newName = searchParams.get("set_name");
        const result = await env.JSONBIN.getWithMetadata(pathname, "arrayBuffer");
        if (!result || !result.value) return jsonError("Item not found", 404);

        const meta = result.metadata || {};
        meta.filename = newName;

        await env.JSONBIN.put(pathname, result.value, { metadata: meta });
        return jsonOK({ ok: true, name: newName, message: "Name updated" });
    }

    // UPDATE METADATA (including note)
    if (searchParams.has("update_meta")) {
        const body = await request.text();
        const result = await env.JSONBIN.getWithMetadata(pathname, "arrayBuffer");
        if (!result || !result.value) return jsonError("Item not found", 404);

        const meta = result.metadata || {};
        meta.note = body;
        if (metadataTooLarge(meta)) return jsonError("Note is too long", 413);

        await env.JSONBIN.put(pathname, result.value, { metadata: meta });
        return jsonOK({ ok: true, message: "Metadata updated" });
    }

    // STANDARD STORE
    let storetype = sParam;
    if (!storetype) {
        storetype = (q || isJson || contentType.includes("json")) ? "json" : "raw";
    }

    // Reject on the declared size, before the body is read into memory.
    let limit = MAX_VALUE_BYTES;
    if (crypt) limit = storetype === "json" ? MAX_ENCRYPTED_JSON_BYTES : MAX_ENCRYPTED_FILE_BYTES;
    // Optional lower cap for encrypted uploads, to stay within the CPU limit.
    if (crypt && Number(env.MAX_ENCRYPTED_BYTES) > 0) {
        limit = Math.min(limit, Number(env.MAX_ENCRYPTED_BYTES));
    }
    if (Number(request.headers.get("content-length")) > limit) return tooLarge(limit);

    if (storetype === "json") {
        let existing = {};
        let existing_meta = {};

        const result = await env.JSONBIN.getWithMetadata(pathname, "arrayBuffer");

        // A field update (?q=) merges into the stored object, so refuse it
        // unless that object can be read. A full replace needs no old value.
        if (q && result?.value) {
            const meta = result.metadata || {};
            let val = bufferToText(result.value);
            if (meta.crypt) {
                if (!crypt) return jsonError(`${pathname} is encrypted`, 403);
                try { val = bufferToText(await decryptStored(result.value, crypt)); } catch (e) { return jsonError("Decryption failed", 401); }
            }
            try { existing = JSON.parse(val); } catch (e) { existing = null; }
            if (!existing || typeof existing !== "object" || Array.isArray(existing)) {
                return jsonError("Stored value is not a JSON object", 400);
            }
        }
        existing_meta = result?.metadata || {};

        let bodyText = await request.text();
        if (encbase64) bodyText = utf8ToBase64(bodyText);

        if (q) existing[q] = bodyText;
        else {
            try { existing = JSON.parse(bodyText); } catch (e) { return jsonError("Invalid JSON", 400); }
        }

        let dataToStore = JSON.stringify(existing);
        let metaToStore = existing_meta;

        // A field update can grow the object past the size of the request.
        if (new TextEncoder().encode(dataToStore).length > limit) return tooLarge(limit);
        if (crypt) dataToStore = await encryptData(dataToStore, crypt);
        metaToStore.crypt = !!crypt;
        metaToStore.filename = filename;
        metaToStore.filetype = "application/json";

        await env.JSONBIN.put(pathname, dataToStore, { metadata: metaToStore });
        return jsonOK({ ok: true, type: "json", encrypted: !!crypt });
    }

    if (storetype === "raw") {
        let existing_meta = {};

        const result = await env.JSONBIN.getWithMetadata(pathname);

        if (result?.metadata) {
            const meta = result.metadata || {};

            try {
                existing_meta = meta;
            } catch (e) { }
        }


        const buffer = await request.arrayBuffer();
        // Content-Length can be absent, so check the real size too.
        if (buffer.byteLength > limit) return tooLarge(limit);
        let toStore = buffer;

        if (crypt) toStore = await encryptBytes(buffer, crypt);
        let metaToStore = existing_meta;
        metaToStore.filename = filename;
        metaToStore.filetype = contentType || "application/octet-stream";
        metaToStore.crypt = !!crypt;
        metaToStore.size = toStore.byteLength;


        await env.JSONBIN.put(pathname, toStore, {
            metadata: metaToStore
        });
        return jsonOK({ stored: filename, type: "raw", size: toStore.byteLength, encrypted: !!crypt });
    }

    return jsonError("Unsupported store type", 400);
}

// ============================================================
// DOWNLOAD TOKEN
// ============================================================

async function createDownloadToken(pathname, filetype, searchParams, env, crypt, filename = null) {
    const filenameForToken = sanitizeFilename(filename || pathname.split("/").pop() || "data");

    const code = searchParams.get("code") || "";
    const expiresSec = parseInt(searchParams.get("expires") || "0", 10) || 0;

    const result = await env.JSONBIN.getWithMetadata(pathname, "arrayBuffer");
    if (!result || !result.value) return jsonError("Source item not found", 404);
    const newMeta = result.metadata || {};

    const oldShare = { shareId: newMeta.shareId };
    const shareId = newShareId();
    let shareLink = `/_s/${shareId}`;
    if (code) shareLink += `.${encodeURIComponent(code)}`;

    newMeta.shareId = shareId;
    newMeta.code = code;
    newMeta.shareActivateStamp = Date.now();
    newMeta.expiresSec = expiresSec;
    newMeta.shareLink = shareLink;
    if (metadataTooLarge(newMeta)) {
        return jsonError("No room for share data: shorten the note or filename", 413);
    }

    // KV removes timed records by itself; its minimum lifetime is 60 seconds.
    const ttl = expiresSec > 1 ? { expirationTtl: Math.max(expiresSec, 60) } : undefined;
    await env.JSONBIN.put(SHARE_RECORD + shareId, pathname, ttl);
    await env.JSONBIN.put(pathname, result.value, { metadata: newMeta });
    await dropShare(env, oldShare);

    if (searchParams.has("json_response")) {
        return jsonOK({
            url: `${shareLink}`,
            filename: filenameForToken
        });
    }

    return new Response(null, {
        status: 302,
        headers: {
            Location: shareLink,
            "Cache-Control": "no-store"
        }
    });
}
