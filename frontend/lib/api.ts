const API = 'http://localhost:5000';

export async function api(path: string, method = 'GET', body?: any, token?: string) {
    const res = await fetch(API + path, {
        method,
        headers: {
            ...(body ? { 'Content-Type': 'application/json' } : {}),
            ...(token ? { Authorization: 'Bearer ' + token } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
    });
    return res.json();
}