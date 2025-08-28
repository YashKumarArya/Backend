"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.postVerdict = postVerdict;
exports.getVerdicts = getVerdicts;
async function postVerdict(req, res) { res.json({ ok: true }); }
async function getVerdicts(req, res) { res.json([]); }
//# sourceMappingURL=verdicts.controller.js.map