"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.createTask = createTask;
exports.listTasks = listTasks;
exports.patchTask = patchTask;
async function createTask(req, res) { res.json({ ok: true }); }
async function listTasks(req, res) { res.json([]); }
async function patchTask(req, res) { res.json({ patched: true }); }
//# sourceMappingURL=tasks.controller.js.map