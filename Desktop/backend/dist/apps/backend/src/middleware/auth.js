"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.authMiddleware = authMiddleware;
function authMiddleware(req, res, next) {
    // TODO: mTLS / JWT + RBAC
    return next();
}
//# sourceMappingURL=auth.js.map