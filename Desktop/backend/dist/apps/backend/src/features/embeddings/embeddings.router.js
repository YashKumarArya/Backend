"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const embeddings_controller_1 = require("./embeddings.controller");
const router = (0, express_1.Router)();
router.post('/:id/embedding', embeddings_controller_1.postEmbedding);
router.get('/:id/similar', embeddings_controller_1.getSimilar);
router.post('/faiss/reindex', embeddings_controller_1.postReindex);
exports.default = router;
//# sourceMappingURL=embeddings.router.js.map