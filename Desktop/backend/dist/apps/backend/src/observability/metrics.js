"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.initMetrics = initMetrics;
exports.metricsHandler = metricsHandler;
// Prometheus metrics exporter stub
function initMetrics() {
    // in dev we don't create a separate server; metrics exposed via route by admin router
    // placeholder: does nothing, real implementation would register metrics collectors
    console.log('Metrics initialized (stub)');
}
function metricsHandler(req, res) {
    res.set('Content-Type', 'text/plain');
    res.send('# HELP placeholder_metric A placeholder metric\n# TYPE placeholder_metric counter\nplaceholder_metric 1\n');
}
//# sourceMappingURL=metrics.js.map