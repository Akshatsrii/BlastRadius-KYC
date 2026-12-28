const API_BASE = (import.meta.env.VITE_API_BASE || '/api').replace(/\/$/, '');

export function apiUrl(path) {
  if (/^https?:\/\//i.test(path)) return path;
  const cleanPath = path.startsWith('/') ? path : `/${path}`;
  if (cleanPath === API_BASE || cleanPath.startsWith(`${API_BASE}/`)) return cleanPath;
  return `${API_BASE}${cleanPath}`;
}

export async function apiRequest(path, token, options = {}) {
  const res = await fetch(apiUrl(path), {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token && { Authorization: `Bearer ${token}` }),
      ...(options.headers || {}),
    },
  });

  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { error: text };
  }

  if (!res.ok) {
    const err = new Error(data?.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return { data, cacheHeader: res.headers.get('x-cache') };
}
