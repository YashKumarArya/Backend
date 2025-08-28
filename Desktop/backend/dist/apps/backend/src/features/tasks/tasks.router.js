"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const tasks_controller_1 = require("./tasks.controller");
const router = (0, express_1.Router)();
router.post('/tasks', tasks_controller_1.createTask);
router.get('/tasks', tasks_controller_1.listTasks);
router.patch('/tasks/:id', tasks_controller_1.patchTask);
exports.default = router;
//# sourceMappingURL=tasks.router.js.map