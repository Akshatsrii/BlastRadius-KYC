const BASE = 'http://127.0.0.1:3000';

async function call(path, token, body, method = body ? 'POST' : 'GET') {
  const res = await fetch(BASE + path, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(token && { Authorization: `Bearer ${token}` }),
    },
    body: body && JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`${path}: ${res.status} ${await res.text()}`);
  return res.json();
}

const login = async (username, password) =>
  (await call('/login', null, { username, password })).token;

(async () => {
  const scanner = await login('scanner1', 'MyLongPass123');
  const admin = await login('admin1', 'MyLongPass456');
  const scan = (mails) => call('/scan', scanner, { employeeId: 'demo-emp', mails });

  console.log('1. Pehla scan:', await scan(['PAN ABCDE1234F', 'password: Test@123']));

  const tasks = (await call('/tasks', admin)).filter((t) => t.employeeId === 'demo-emp');
  console.log('2. Tasks:', tasks.map((t) => t.action));

  for (const t of tasks) {
    await call(`/tasks/${t._id}/approve`, admin, null, 'POST');
  }
  console.log('3. Approved:', tasks.length);

  console.log('4. Cleanup ke baad scan:', await scan(['Kal meeting hai']));
  console.log('5. Audit:', await call('/audit/verify', admin));
})().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
