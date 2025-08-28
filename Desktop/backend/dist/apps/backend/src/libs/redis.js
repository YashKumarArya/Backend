"use strict";
// Lightweight Redis-backed dedupe helper with in-memory fallback
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.setIfNotExists = setIfNotExists;
exports.del = del;
async function tryImportIoredis() {
    try {
        // @ts-ignore - ioredis is optional; dynamically import if present
        const mod = await Promise.resolve().then(() => __importStar(require('ioredis')));
        return mod.default || mod;
    }
    catch (e) {
        return null;
    }
}
let _client = null;
let _inMemory = null;
async function getClient() {
    if (_client)
        return _client;
    const Redis = await tryImportIoredis();
    if (Redis) {
        const url = process.env.REDIS_URL || 'redis://127.0.0.1:6379';
        _client = new Redis(url);
        _client.on('error', (e) => console.warn('redis client error', e?.message || e));
        return _client;
    }
    // fallback to in-memory map with TTL semantics
    if (!_inMemory)
        _inMemory = new Map();
    return null;
}
async function setIfNotExists(key, ttlMs = 24 * 60 * 60 * 1000) {
    const client = await getClient();
    // If redis available, use SET NX PX
    if (client) {
        try {
            const res = await client.set(key, '1', 'PX', String(ttlMs), 'NX');
            return res === 'OK';
        }
        catch (e) {
            console.warn('redis setIfNotExists failed', e?.message || e);
            // fall through to in-memory
        }
    }
    // in-memory fallback
    if (!_inMemory)
        _inMemory = new Map();
    const now = Date.now();
    const expiresAt = _inMemory.get(key) || 0;
    if (expiresAt > now)
        return false;
    _inMemory.set(key, now + ttlMs);
    // schedule cleanup
    setTimeout(() => {
        const cur = _inMemory?.get(key) || 0;
        if (cur <= Date.now())
            _inMemory?.delete(key);
    }, ttlMs + 1000);
    return true;
}
async function del(key) {
    const client = await getClient();
    if (client) {
        try {
            await client.del(key);
            return true;
        }
        catch (e) {
            return false;
        }
    }
    if (_inMemory) {
        _inMemory.delete(key);
        return true;
    }
    return false;
}
//# sourceMappingURL=redis.js.map