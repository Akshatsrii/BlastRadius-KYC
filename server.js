require('dotenv').config();
const mongoose = require('mongoose');
const createApp = require('./app');

const app = createApp(process.env.JWT_SECRET, process.env.AUDIT_KEY);
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '127.0.0.1';
const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/blastradius';

let server;

async function shutdown(signal) {
  console.log(`${signal} received, shutting down gracefully...`);
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  await mongoose.disconnect();
  process.exit(0);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

mongoose
  .connect(MONGO_URI)
  .then(() => {
    server = app.listen(PORT, HOST, () => console.log('Server ready'));
  })
  .catch((err) => {
    console.error('MongoDB connection failed:', err.message);
    process.exit(1);
  });
