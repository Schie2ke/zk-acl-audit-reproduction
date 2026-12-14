'use strict';
const fs = require('node:fs');
const path = require('node:path');
const deps = process.env.ZKFW_NODE_MODULES;
const {CircomRunner, bindings} = require(path.join(deps, 'circom2'));
const runner = new CircomRunner({
  args: process.argv.slice(2), env: process.env,
  preopens: {'.': '.'}, bindings: {...bindings, fs, path: path.posix}
});
runner.execute(fs.readFileSync(path.join(deps, 'circom2/circom.wasm')))
  .catch(err => {console.error(err); process.exitCode = 1;});
