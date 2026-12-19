'use client';
import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { generateKeys, encryptForRecipient, decryptPackage, fingerprint } from '@/lib/crypto';

const box = 'border rounded-lg p-4 bg-white';
const btn = 'bg-teal-600 text-white px-4 py-2 rounded hover:bg-teal-700';
const input = 'border rounded px-3 py-2 w-full';

export default function Home() {
  const [token, setToken] = useState('');
  const [me, setMe] = useState('');
  const [tab, setTab] = useState<'send' | 'inbox'>('send');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [log, setLog] = useState<string[]>([]);
  const [users, setUsers] = useState<string[]>([]);
  const [recipient, setRecipient] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [files, setFiles] = useState<any[]>([]);
  const [status, setStatus] = useState('');

  const say = (s: string) => setLog((l) => [...l, s]);

  async function refresh(t = token) {
    console.log('Refreshing users with token:', !!t);

    const u = await api('/users', 'GET', undefined, t);
    console.log('Users response:', u);

    setUsers(u.users || []);

    const f = await api('/files', 'GET', undefined, t);
    console.log('Files response:', f);

    setFiles(f.files || []);
  }
  useEffect(() => { if (token) refresh(); }, [token]);

  async function register() {
    setLog([]);
    const keys = generateKeys();
    const r = await api('/register', 'POST', { username, password, publicKey: keys.publicKey });
    if (r.error) return say('Error: ' + r.error);
    localStorage.setItem('sk:' + username, keys.secretKey);
    say('Registered. Keys were generated in your browser; the private key stays on this device.');
    say('Your public key fingerprint: ' + fingerprint(keys.publicKey));
  }

  async function login() {
    setLog([]);
    const r = await api('/login', 'POST', { username, password });
    if (r.error) return say('Error: ' + r.error);
    if (!localStorage.getItem('sk:' + r.username))
      alert('Warning: no private key found on this device, so you cannot decrypt received files here.');
    setToken(r.token);
    setMe(r.username);
  }

  async function send() {
    if (!file || !recipient) return say('Choose a file and a recipient first.');
    setLog([]);
    const pk = await api(`/users/${recipient}/publickey`, 'GET', undefined, token);
    if (pk.error) return say('Error: ' + pk.error);
    say(`1. Got ${recipient}'s public key (fingerprint ${fingerprint(pk.publicKey)})`);
    const bytes = new Uint8Array(await file.arrayBuffer());
    const { pkg, t } = encryptForRecipient(bytes, file.name, pk.publicKey);
    say(`2. Encrypted file on this device with ChaCha20-Poly1305 (${t.encrypt.toFixed(1)} ms)`);
    say(`3. ML-KEM-768 shared secret established (${t.kem.toFixed(1)} ms)`);
    say(`4. File key wrapped with derived key (${t.wrap.toFixed(1)} ms)`);
    const r = await api('/files', 'POST', { recipient, filename: file.name, package: pkg }, token);
    say(r.ok ? '5. Uploaded. The server only holds encrypted data.' : 'Error: ' + r.error);
    refresh();
  }

  async function download(id: number) {
    setStatus('');
    const r = await api(`/files/${id}`, 'GET', undefined, token);
    if (r.error) return setStatus('❌ Server refused: ' + r.error);
    try {
      const sk = localStorage.getItem('sk:' + me)!;
      const { bytes, name, t } = decryptPackage(r.package, sk);
      setStatus(`✅ Integrity verified. Decrypted in ${(t.kem + t.unwrap + t.decrypt).toFixed(1)} ms`);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([bytes as BlobPart]));
      a.download = name;
      a.click();
    } catch {
      setStatus('❌ Authentication failed: the file was modified or the key is wrong.');
    }
  }

  return (
    <main className="min-h-screen bg-gray-100 text-black p-8">
      <div className="max-w-3xl mx-auto space-y-4">
        <h1 className="text-3xl font-bold text-teal-700">QShare</h1>
        <p className="text-gray-600">Post-quantum secure file sharing (ML-KEM-768 + ChaCha20-Poly1305)</p>

        {!token ? (
          <div className={box + ' space-y-3'}>
            <input className={input} placeholder="Username" value={username} onChange={(e) => setUsername(e.target.value)} />
            <input className={input} type="password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} />
            <div className="flex gap-2">
              <button className={btn} onClick={register}>Register</button>
              <button className={btn} onClick={login}>Login</button>
            </div>
          </div>
        ) : (
          <>
            <div className="flex justify-between items-center">
              <span>Logged in as <b>{me}</b></span>
              <div className="flex gap-2">
                <button
                  className={btn}
                  onClick={() => {
                    console.log('Send button clicked!');
                    setTab('send');
                  }}
                >
                  Send a file
                </button>
                <button className={btn} onClick={() => { setTab('inbox'); refresh(); }}>Inbox</button>
                <button className="border px-4 py-2 rounded" onClick={() => { setToken(''); setMe(''); setLog([]); }}>Log out</button>
              </div>
            </div>

            {tab === 'send' && (
              <div className={box + ' space-y-3'}>
                <input type="file" onChange={(e) => setFile(e.target.files?.[0] || null)} />
                <select className={input} value={recipient} onChange={(e) => setRecipient(e.target.value)}>
                  <option value="">Choose recipient…</option>
                  {users.map((u) => <option key={u}>{u}</option>)}
                </select>
                <button className={btn} onClick={send}>Encrypt &amp; Send</button>
              </div>
            )}

            {tab === 'inbox' && (
              <div className={box}>
                {files.length === 0 && <p>No files yet.</p>}
                {files.map((f) => (
                  <div key={f.id} className="flex justify-between items-center border-b py-2">
                    <span>{f.filename} <span className="text-gray-500">from {f.sender}</span></span>
                    <button className={btn} onClick={() => download(f.id)}>Download &amp; Decrypt</button>
                  </div>
                ))}
                {status && <p className="mt-3 font-semibold">{status}</p>}
              </div>
            )}
          </>
        )}

        {log.length > 0 && (
          <div className={box}>
            {log.map((l, i) => <p key={i} className="text-sm">{l}</p>)}
          </div>
        )}
      </div>
    </main>
  );
}