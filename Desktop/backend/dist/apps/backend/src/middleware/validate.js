"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.validateSchema = validateSchema;
function validateSchema(schema) {
    return (req, res, next) => {
        // run schema validation (zod/class-validator)
        return next();
    };
}
//# sourceMappingURL=validate.js.map