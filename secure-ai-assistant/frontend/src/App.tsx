import { useState } from "react";
import { useAuth } from "./auth";
import Admin from "./pages/Admin";
import Chat from "./pages/Chat";
import Login from "./pages/Login";

export default function App() {
  const { user, loading, logout } = useAuth();
  const [view, setView] = useState<"chat" | "admin">("chat");

  if (loading) {
    return <div className="flex h-full items-center justify-center text-gray-400">Loading…</div>;
  }
  if (!user) return <Login />;

  // Only the administrator gets the extra "Admin" tab (the backend also refuses everyone else)
  if (user.role !== "admin") return <Chat />;

  return (
    <div className="flex h-full flex-col">
      <nav className="flex items-center gap-2 px-4 pt-3">
        {(["chat", "admin"] as const).map((v) => (
          <button
            key={v}
            onClick={() => setView(v)}
            className={`rounded-lg px-4 py-1.5 text-sm font-medium ${view === v ? "bg-indigo-500" : "glass hover:bg-white/10"}`}
          >
            {v === "chat" ? "Chat" : "Admin"}
          </button>
        ))}
        <button onClick={logout} className="ml-auto rounded-lg border border-white/10 px-3 py-1 text-sm hover:bg-white/10">
          Log out
        </button>
      </nav>
      <div className="min-h-0 flex-1">{view === "chat" ? <Chat /> : <Admin />}</div>
    </div>
  );
}