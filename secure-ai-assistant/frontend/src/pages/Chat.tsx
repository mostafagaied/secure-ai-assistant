import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, api } from "../api";
import { useAuth } from "../auth";

interface Message {
  role: "user" | "assistant" | "error";
  text: string;
}

const SUGGESTIONS = ["What is on my schedule today?", "What are my grades?", "Summarize the exam regulations"];

export default function Chat() {
  const { user, logout } = useAuth();
  const [messages, setMessages] = useState<Message[]>([
    { role: "assistant", text: `Hello ${user?.name.split(" ")[0]}, how can I help you today?` },
  ]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, busy]);

  async function send(text: string) {
    const message = text.trim();
    if (!message || busy) return;
    setInput("");
    setMessages((m) => [...m, { role: "user", text: message }]);
    setBusy(true);
    try {
      const res = await api.chat(message);
      setMessages((m) => [...m, { role: "assistant", text: res.reply }]);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        logout(); // token expired
        return;
      }
      setMessages((m) => [...m, { role: "error", text: err instanceof Error ? err.message : "Something went wrong" }]);
    } finally {
      setBusy(false);
    }
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    void send(input);
  }

  return (
    <div className="mx-auto flex h-full max-w-3xl flex-col p-4">
      <header className="glass mb-4 flex items-center justify-between rounded-2xl px-5 py-3">
        <div className="flex items-center gap-3">
          <span className="text-2xl">🛡️</span>
          <div>
            <h1 className="font-semibold leading-tight">Secure AI Assistant</h1>
            <p className="text-xs text-gray-400">
              {user?.name} · {user?.role} · {user?.department}
            </p>
          </div>
        </div>
        <button onClick={logout} className="rounded-lg border border-white/10 px-3 py-1 text-sm hover:bg-white/10">
          Log out
        </button>
      </header>

      <main className="glass flex-1 space-y-3 overflow-y-auto rounded-2xl p-5">
        {messages.map((m, i) => (
          <div key={i} className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}>
            <div
              className={`max-w-[80%] whitespace-pre-wrap rounded-2xl px-4 py-2 text-sm leading-relaxed ${
                m.role === "user"
                  ? "bg-indigo-500 text-white"
                  : m.role === "error"
                    ? "bg-red-500/15 text-red-300"
                    : "bg-white/10 text-gray-100"
              }`}
            >
              {m.text}
            </div>
          </div>
        ))}
        {busy && (
          <div className="flex justify-start">
            <div className="rounded-2xl bg-white/10 px-4 py-2 text-sm text-gray-400">Thinking…</div>
          </div>
        )}
        <div ref={bottomRef} />
      </main>

      <div className="mt-3 flex flex-wrap gap-2">
        {SUGGESTIONS.map((s) => (
          <button
            key={s}
            onClick={() => void send(s)}
            disabled={busy}
            className="rounded-full border border-white/10 px-3 py-1 text-xs text-gray-300 hover:bg-white/10 disabled:opacity-40"
          >
            {s}
          </button>
        ))}
      </div>

      <form onSubmit={onSubmit} className="glass mt-3 flex gap-2 rounded-2xl p-2">
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask your assistant…"
          className="flex-1 bg-transparent px-3 py-2 outline-none"
        />
        <button
          disabled={busy || !input.trim()}
          className="rounded-xl bg-indigo-500 px-5 py-2 font-medium hover:bg-indigo-400 disabled:opacity-40"
        >
          Send
        </button>
      </form>
    </div>
  );
}
