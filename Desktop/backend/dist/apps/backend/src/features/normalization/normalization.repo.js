"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.normalizationRepo = void 0;
exports.normalizationRepo = {
    _store: new Map(),
    async save(id, normalized) {
        if (!id || !normalized)
            return;
        this._store.set(id, { normalized, savedAt: Date.now() });
        return this._store.get(id);
    },
    async get(id) {
        return this._store.get(id);
    }
};
//# sourceMappingURL=normalization.repo.js.map