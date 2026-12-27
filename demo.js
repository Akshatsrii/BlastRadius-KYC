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
  const scan = (employeeId, mails) => call('/scan', scanner, { employeeId, mails });

  // Flow A: Scan -> Approve -> Clean rescan => tasks verified
  console.log('1. Initial scan (demo-emp):', await scan('demo-emp', ['PAN ABCDE1234F', 'password: Test@123']));
  const tasks = (await call('/tasks', admin)).filter((t) => t.employeeId === 'demo-emp');
  console.log('2. Tasks:', tasks.map((t) => t.action));
  for (const t of tasks) {
    await call(`/tasks/${t._id}/approve`, admin, null, 'POST');
  }
  console.log('3. Approved:', tasks.length);
  console.log('4. Post-cleanup scan:', await scan('demo-emp', ['Monthly compliance review tomorrow']));
  console.log(
    '5. Remaining pending (demo-emp):',
    (await call('/tasks', admin)).filter((t) => t.employeeId === 'demo-emp').length
  );

  // Flow B: Scan -> Approve -> Dirty rescan => task reopens as pending
  await scan('demo-emp-2', ['PAN ABCDE1234F']);
  const t2 = (await call('/tasks', admin)).filter((t) => t.employeeId === 'demo-emp-2');
  for (const t of t2) {
    await call(`/tasks/${t._id}/approve`, admin, null, 'POST');
  }
  await scan('demo-emp-2', ['PAN ABCDE1234F']);
  const reopened = (await call('/tasks', admin)).filter((t) => t.employeeId === 'demo-emp-2');
  console.log(
    '6. Dirty rescan reopened pending (demo-emp-2):',
    reopened.map((t) => `${t.type}:${t.status}`)
  );

  console.log('7. Audit:', await call('/audit/verify', admin));
})().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
