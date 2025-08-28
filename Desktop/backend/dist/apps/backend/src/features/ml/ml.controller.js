"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.postAgentOutput = postAgentOutput;
exports.postAggregate = postAggregate;
async function postAgentOutput(req, res) { res.json({ ok: true }); }
async function postAggregate(req, res) { res.json({ aggregated: true }); }
//# sourceMappingURL=ml.controller.js.map