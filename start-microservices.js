require('dotenv').config();
const { spawn } = require('child_process');
const path = require('path');

const services = [
  { name: 'audit-svc', entry: path.join(__dirname, 'microservices', 'audit-svc', 'index.js') },
  { name: 'scanner-svc', entry: path.join(__dirname, 'microservices', 'scanner-svc', 'index.js') },
  { name: 'ai-rag-svc', entry: path.join(__dirname, 'microservices', 'ai-rag-svc', 'index.js') },
  { name: 'gateway', entry: path.join(__dirname, 'microservices', 'gateway', 'index.js') },
];

const children = [];

function shutdown(signal) {
  console.log(`\n${signal} received, stopping all microservices...`);
  for (const child of children) {
    if (!child.killed) child.kill('SIGTERM');
  }
  setTimeout(() => process.exit(0), 500);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

for (const svc of services) {
  const child = spawn(process.execPath, [svc.entry], {
    stdio: 'inherit',
    env: process.env,
  });
  child.on('exit', (code) => {
    if (code && code !== 0) {
      console.error(`${svc.name} exited with code ${code}`);
    }
  });
  children.push(child);
}
