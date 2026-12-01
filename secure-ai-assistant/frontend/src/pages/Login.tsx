import { useState, type FormEvent } from "react";
import { useAuth } from "../auth";

const DEMO_ACCOUNTS = [
  { label: "Alice (student)", email: "alice@univ.test" },
  { label: "Bob (student)", email: "bob@univ.test" },
  { label: "Prof. Claire", email: "claire@univ.test" },
  { label: "Prof. Marc", email: "marc@univ.test" },
  { label: "Dave (admin)", email: "admin@univ.test" },
];

export default function Login() {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      await login(email, password);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex h-full items-center justify-center p-4">
      <form onSubmit={onSubmit} className="glass w-full max-w-sm space-y-4 rounded-2xl p-8 shadow-2xl">
        <div className="text-center">
          <div className="text-3xl">🛡️</div>
          <h1 className="mt-2 text-xl font-semibold">Secure AI Assistant</h1>
          <p className="text-sm text-gray-400">Sign in to your workspace</p>
        </div>

        <input
          type="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="Email"
          className="w-full rounded-lg border border-white/10 bg-black/30 px-3 py-2 outline-none focus:border-indigo-400"
        />
        <input
          type="password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Password"
          className="w-full rounded-lg border border-white/10 bg-black/30 px-3 py-2 outline-none focus:border-indigo-400"
        />

        {error && <p className="rounded-lg bg-red-500/10 px-3 py-2 text-sm text-red-300">{error}</p>}

        <button
          disabled={busy}
          className="w-full rounded-lg bg-indigo-500 py-2 font-medium transition hover:bg-indigo-400 disabled:opacity-50"
        >
          {busy ? "Signing in…" : "Sign in"}
        </button>

        <div className="border-t border-white/10 pt-4">
          <p className="mb-2 text-xs uppercase tracking-wide text-gray-500">Demo accounts (password: Password123!)</p>
          <div className="flex flex-wrap gap-2">
            {DEMO_ACCOUNTS.map((a) => (
              <button
                type="button"
                key={a.email}
                onClick={() => {
                  setEmail(a.email);
                  setPassword("Password123!");
                }}
                className="rounded-full border border-white/10 px-3 py-1 text-xs text-gray-300 hover:bg-white/10"
              >
                {a.label}
              </button>
            ))}
          </div>
        </div>
      </form>
    </div>
  );
}
