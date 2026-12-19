'use client';
import { useState } from 'react';
import { api } from '@/lib/api';
import { generateKeys, encryptForRecipient, decryptPackage } from '@/lib/crypto';

type Result = { name: string; pass: boolean; detail: string };
type Row = { mb: number; enc: number; kem: number; wrap: number; dec: number; ok: boolean };

const SIZES_MB = [1, 5, 20]; // change these to test other file sizes
const box = 'border rounded-lg p-4 bg-white space-y-2';
const btn = 'bg-teal-600 text-white px-4 py-2 rounded hover:bg-teal-700 disabled:opacity-50';
const input = 'border rounded px-3 py-2 w-full';
const pause = () => new Promise((r) => setTimeout(r, 50));

export default function Tests() {
    const [username, setUsername] = useState('');
    const [password, setPassword] = useState('');
    const [token, setToken] = useState('');
    const [me, setMe] = useState('');
    const [msg, setMsg] = useState('');
    const [results, setResults] = useState<Result[]>([]);
    const [serverView, setServerView] = useState('');
    const [rows, setRows] = useState<Row[]>([]);
    const [keygenMs, setKeygenMs] = useState(0);
    const [busy, setBusy] = useState(false);

    async function login() {
        const r = await api('/login', 'POST', { username, password });
        if (r.error) return setMsg('Error: ' + r.error);
        if (!localStorage.getItem('sk:' + r.username))
            return setMsg('No private key for this user on this browser. Use an account registered in this browser.');
        setToken(r.token); setMe(r.username); setMsg('');
    }

    async function runSecurity() {
        setBusy(true); setResults([]); setServerView('');
        const out: Result[] = [];
        const push = (name: string, pass: boolean, detail: string) => {
            out.push({ name, pass, detail }); setResults([...out]);
        };
        const sk = localStorage.getItem('sk:' + me)!;

        // set up a fresh test file (sent to yourself) so real files are never touched
        const pk = await api(`/users/${me}/publickey`, 'GET', undefined, token);
        const plain = new TextEncoder().encode('QShare test message: only the recipient should read this.');
        const { pkg } = encryptForRecipient(plain, 'selftest.txt', pk.publicKey);
        await api('/files', 'POST', { recipient: me, filename: 'selftest.txt', package: pkg }, token);
        const list = await api('/files', 'GET', undefined, token);
        const id = list.files.find((f: any) => f.filename === 'selftest.txt').id;

        // Test 1: correct recipient
        const dl = await api(`/files/${id}`, 'GET', undefined, token);
        try {
            const r = decryptPackage(dl.package, sk);
            push('1. Correct recipient can decrypt', true, 'Decrypted: "' + new TextDecoder().decode(r.bytes) + '"');
        } catch { push('1. Correct recipient can decrypt', false, 'Decryption failed'); }

        // What the server sees
        setServerView(
            `Original file: "${new TextDecoder().decode(plain)}" (${plain.length} bytes)\n\n` +
            `Server stores:\n  encryptedFile: ${dl.package.encryptedFile.slice(0, 70)}...\n` +
            `  wrappedKey: ${dl.package.wrappedKey.slice(0, 70)}...\n` +
            `  kemCiphertext: ${dl.package.kemCiphertext.slice(0, 70)}... (${dl.package.kemCiphertext.length} base64 chars)\n` +
            `The server has no private key, so none of this can be decrypted there.`);
        await pause();

        // Test 2: a different user (Charlie)
        const cname = 'charlie' + Math.floor(Math.random() * 100000);
        const ck = generateKeys();
        await api('/register', 'POST', { username: cname, password: 'x12345', publicKey: ck.publicKey });
        const ct = (await api('/login', 'POST', { username: cname, password: 'x12345' })).token;
        const blocked = await api(`/files/${id}`, 'GET', undefined, ct);
        push('2a. Server refuses another user', !!blocked.error, 'Server replied: ' + (blocked.error || 'file was returned!'));
        try {
            decryptPackage(dl.package, ck.secretKey);
            push('2b. Wrong private key cannot decrypt', false, 'Charlie decrypted the file!');
        } catch { push('2b. Wrong private key cannot decrypt', true, 'Even with the encrypted bytes, decryption failed'); }
        await pause();

        // Test 3: tampering
        await api(`/debug/tamper/${id}`, 'POST', undefined, token);
        const bad = await api(`/files/${id}`, 'GET', undefined, token);
        try {
            decryptPackage(bad.package, sk);
            push('3. Tampered ciphertext is detected', false, 'Modification was NOT detected');
        } catch { push('3. Tampered ciphertext is detected', true, 'One flipped bit was rejected: authentication failed'); }
        setBusy(false);
    }

    async function runPerf() {
        setBusy(true); setRows([]);
        let s = performance.now();
        const keys = generateKeys();
        setKeygenMs(performance.now() - s);
        const out: Row[] = [];
        for (const mb of SIZES_MB) {
            await pause();
            const data = new Uint8Array(mb * 1024 * 1024);
            for (let i = 0; i < data.length; i += 65536) crypto.getRandomValues(data.subarray(i, i + 65536));
            const { pkg, t } = encryptForRecipient(data, 'perf.bin', keys.publicKey);
            const d = decryptPackage(pkg, keys.secretKey);
            out.push({
                mb, enc: t.encrypt, kem: t.kem, wrap: t.wrap,
                dec: d.t.kem + d.t.unwrap + d.t.decrypt,
                ok: d.bytes.length === data.length,
            });
            setRows([...out]);
        }
        setBusy(false);
    }

    const maxEnc = Math.max(1, ...rows.map((r) => r.enc));

    return (
        <main className="min-h-screen bg-gray-100 text-black p-8">
            <div className="max-w-3xl mx-auto space-y-4">
                <h1 className="text-3xl font-bold text-teal-700">QShare: Security &amp; Performance Tests</h1>

                {!token ? (
                    <div className={box}>
                        <p>Log in with an account you registered in this browser.</p>
                        <input className={input} placeholder="Username" value={username} onChange={(e) => setUsername(e.target.value)} />
                        <input className={input} type="password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} />
                        <button className={btn} onClick={login}>Login</button>
                        {msg && <p className="text-red-600">{msg}</p>}
                    </div>
                ) : (
                    <>
                        <div className={box}>
                            <h2 className="font-semibold text-lg">Security tests (logged in as {me})</h2>
                            <button className={btn} disabled={busy} onClick={runSecurity}>Run security tests</button>
                            {results.map((r, i) => (
                                <p key={i} className={r.pass ? 'text-green-700' : 'text-red-600'}>
                                    {r.pass ? 'PASS' : 'FAIL'} · <b>{r.name}</b>: {r.detail}
                                </p>
                            ))}
                            {serverView && (
                                <div>
                                    <h3 className="font-semibold mt-3">What the server sees</h3>
                                    <pre className="bg-gray-900 text-green-300 text-xs p-3 rounded overflow-x-auto whitespace-pre-wrap break-all">{serverView}</pre>
                                </div>
                            )}
                        </div>

                        <div className={box}>
                            <h2 className="font-semibold text-lg">Performance test</h2>
                            <button className={btn} disabled={busy} onClick={runPerf}>Run performance test</button>
                            {rows.length > 0 && (
                                <>
                                    <p className="text-sm">ML-KEM-768 key generation: {keygenMs.toFixed(1)} ms</p>
                                    <table className="w-full text-sm">
                                        <thead><tr className="text-left border-b">
                                            <th>Size</th><th>Encrypt</th><th>ML-KEM</th><th>Wrap key</th><th>Decrypt (total)</th><th>Speed</th><th>Correct</th>
                                        </tr></thead>
                                        <tbody>
                                            {rows.map((r) => (
                                                <tr key={r.mb} className="border-b">
                                                    <td>{r.mb} MB</td><td>{r.enc.toFixed(1)} ms</td><td>{r.kem.toFixed(1)} ms</td>
                                                    <td>{r.wrap.toFixed(1)} ms</td><td>{r.dec.toFixed(1)} ms</td>
                                                    <td>{(r.mb / (r.enc / 1000)).toFixed(0)} MB/s</td><td>{r.ok ? 'Yes' : 'No'}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                    <h3 className="font-semibold mt-2">File encryption time</h3>
                                    {rows.map((r) => (
                                        <div key={r.mb} className="flex items-center gap-2 text-sm">
                                            <span className="w-14">{r.mb} MB</span>
                                            <div className="bg-teal-600 h-4 rounded" style={{ width: `${(r.enc / maxEnc) * 100}%`, minWidth: 4 }} />
                                            <span>{r.enc.toFixed(0)} ms</span>
                                        </div>
                                    ))}
                                </>
                            )}
                        </div>
                    </>
                )}
            </div>
        </main>
    );
}