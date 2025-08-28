"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.postEmbedding = postEmbedding;
exports.getSimilar = getSimilar;
exports.postReindex = postReindex;
async function postEmbedding(req, res) { res.json({ ok: true }); }
async function getSimilar(req, res) { res.json([]); }
async function postReindex(req, res) { res.json({ started: true }); }
//# sourceMappingURL=embeddings.controller.js.map