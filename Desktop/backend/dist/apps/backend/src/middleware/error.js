"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.errorHandler = errorHandler;
function errorHandler(err, _req, res, _next) {
    // central error handler
    const status = err.status || 500;
    res.status(status).json({ error: err.message || 'Internal Server Error' });
}
//# sourceMappingURL=error.js.map